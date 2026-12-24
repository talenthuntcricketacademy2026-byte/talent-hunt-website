-- Talent Hunt Sports Association & Cricket Academy
-- Supabase schema for gallery, players, tournaments, notices and admissions.
-- Apply in a NEW Supabase project after reviewing the project URL and keys.

create extension if not exists pgcrypto;

do $$ begin
  create type public.app_role as enum ('founder','staff');
exception when duplicate_object then null; end $$;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null default '',
  role public.app_role not null default 'staff',
  can_manage_gallery boolean not null default false,
  can_manage_players boolean not null default false,
  can_manage_tournaments boolean not null default false,
  can_manage_notices boolean not null default false,
  can_manage_admissions boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.gallery_items (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  description text not null default '',
  media_type text not null check (media_type in ('image','video')),
  storage_path text,
  external_url text,
  album text not null default 'General',
  is_published boolean not null default false,
  display_order integer not null default 0,
  created_by uuid references auth.users(id) on delete set null,
  created_at timestamptz not null default now(),
  constraint gallery_media_location check (storage_path is not null or external_url is not null)
);

create table if not exists public.players (
  id uuid primary key default gen_random_uuid(),
  full_name text not null,
  age_group text not null default '',
  branch text not null default '',
  batting_style text not null default '',
  bowling_style text not null default '',
  achievements text not null default '',
  photo_path text,
  is_published boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.tournaments (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  category text not null default '',
  venue text not null default '',
  starts_on date,
  ends_on date,
  description text not null default '',
  status text not null default 'upcoming' check (status in ('upcoming','ongoing','completed')),
  is_published boolean not null default false,
  created_at timestamptz not null default now()
);

create table if not exists public.tournament_matches (
  id uuid primary key default gen_random_uuid(),
  tournament_id uuid not null references public.tournaments(id) on delete cascade,
  match_number integer,
  team_a text not null,
  team_b text not null,
  scheduled_at timestamptz,
  venue text not null default '',
  result text not null default '',
  score_a text not null default '',
  score_b text not null default '',
  created_at timestamptz not null default now()
);

create table if not exists public.notices (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  body text not null default '',
  category text not null default 'announcement',
  publish_from timestamptz,
  publish_until timestamptz,
  is_published boolean not null default false,
  created_at timestamptz not null default now()
);

create table if not exists public.admissions (
  id uuid primary key default gen_random_uuid(),
  student_name text not null,
  date_of_birth date,
  parent_name text not null,
  phone text not null,
  email text not null default '',
  branch text not null,
  age_group text not null default '',
  message text not null default '',
  status text not null default 'new' check (status in ('new','contacted','accepted','closed')),
  created_at timestamptz not null default now()
);

create index if not exists gallery_published_order_idx on public.gallery_items (is_published, display_order, created_at desc);
create index if not exists players_published_idx on public.players (is_published, full_name);
create index if not exists tournaments_public_date_idx on public.tournaments (is_published, starts_on);
create index if not exists notices_public_date_idx on public.notices (is_published, created_at desc);
create index if not exists admissions_created_idx on public.admissions (created_at desc);

create or replace function public.is_founder()
returns boolean language sql stable security definer set search_path = public
as $$ select exists (select 1 from public.profiles p where p.id = auth.uid() and p.role = 'founder') $$;

create or replace function public.can_manage(permission_name text)
returns boolean language sql stable security definer set search_path = public
as $$
  select exists (
    select 1 from public.profiles p
    where p.id = auth.uid()
      and (p.role = 'founder' or
        case permission_name
          when 'gallery' then p.can_manage_gallery
          when 'players' then p.can_manage_players
          when 'tournaments' then p.can_manage_tournaments
          when 'notices' then p.can_manage_notices
          when 'admissions' then p.can_manage_admissions
          else false
        end)
  )
$$;

alter table public.profiles enable row level security;
alter table public.gallery_items enable row level security;
alter table public.players enable row level security;
alter table public.tournaments enable row level security;
alter table public.tournament_matches enable row level security;
alter table public.notices enable row level security;
alter table public.admissions enable row level security;

drop policy if exists "Users can read own profile" on public.profiles;
create policy "Users can read own profile" on public.profiles for select to authenticated using (id = auth.uid() or public.is_founder());
drop policy if exists "Founder manages profiles" on public.profiles;
create policy "Founder manages profiles" on public.profiles for all to authenticated using (public.is_founder()) with check (public.is_founder());

drop policy if exists "Public reads published gallery" on public.gallery_items;
create policy "Public reads published gallery" on public.gallery_items for select to anon, authenticated using (is_published or public.can_manage('gallery'));
drop policy if exists "Gallery managers write gallery" on public.gallery_items;
create policy "Gallery managers write gallery" on public.gallery_items for all to authenticated using (public.can_manage('gallery')) with check (public.can_manage('gallery'));

drop policy if exists "Public reads published players" on public.players;
create policy "Public reads published players" on public.players for select to anon, authenticated using (is_published or public.can_manage('players'));
drop policy if exists "Player managers write players" on public.players;
create policy "Player managers write players" on public.players for all to authenticated using (public.can_manage('players')) with check (public.can_manage('players'));

drop policy if exists "Public reads published tournaments" on public.tournaments;
create policy "Public reads published tournaments" on public.tournaments for select to anon, authenticated using (is_published or public.can_manage('tournaments'));
drop policy if exists "Tournament managers write tournaments" on public.tournaments;
create policy "Tournament managers write tournaments" on public.tournaments for all to authenticated using (public.can_manage('tournaments')) with check (public.can_manage('tournaments'));

drop policy if exists "Public reads matches for published tournaments" on public.tournament_matches;
create policy "Public reads matches for published tournaments" on public.tournament_matches for select to anon, authenticated using (
  exists (select 1 from public.tournaments t where t.id = tournament_id and t.is_published)
  or public.can_manage('tournaments')
);
drop policy if exists "Tournament managers write matches" on public.tournament_matches;
create policy "Tournament managers write matches" on public.tournament_matches for all to authenticated using (public.can_manage('tournaments')) with check (public.can_manage('tournaments'));

drop policy if exists "Public reads published notices" on public.notices;
create policy "Public reads published notices" on public.notices for select to anon, authenticated using (is_published or public.can_manage('notices'));
drop policy if exists "Notice managers write notices" on public.notices;
create policy "Notice managers write notices" on public.notices for all to authenticated using (public.can_manage('notices')) with check (public.can_manage('notices'));

drop policy if exists "Anyone can submit an admission enquiry" on public.admissions;
create policy "Anyone can submit an admission enquiry" on public.admissions for insert to anon, authenticated with check (true);
drop policy if exists "Admission managers read enquiries" on public.admissions;
create policy "Admission managers read enquiries" on public.admissions for select to authenticated using (public.can_manage('admissions'));
drop policy if exists "Admission managers update enquiries" on public.admissions;
create policy "Admission managers update enquiries" on public.admissions for update to authenticated using (public.can_manage('admissions')) with check (public.can_manage('admissions'));

-- Create a public-read media bucket. Upload/update/delete remains admin-only.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('talent-hunt-media','talent-hunt-media',true,52428800,array['image/jpeg','image/png','image/webp','image/gif','video/mp4','video/webm'])
on conflict (id) do update set public = true, file_size_limit = 52428800;

drop policy if exists "Public can view Talent Hunt media" on storage.objects;
create policy "Public can view Talent Hunt media" on storage.objects for select to anon, authenticated using (bucket_id = 'talent-hunt-media');
drop policy if exists "Authorized staff upload Talent Hunt media" on storage.objects;
create policy "Authorized staff upload Talent Hunt media" on storage.objects for insert to authenticated with check (
  bucket_id = 'talent-hunt-media' and (
    public.can_manage('gallery') or public.can_manage('players')
  )
);
drop policy if exists "Authorized staff update Talent Hunt media" on storage.objects;
create policy "Authorized staff update Talent Hunt media" on storage.objects for update to authenticated using (
  bucket_id = 'talent-hunt-media' and (public.can_manage('gallery') or public.can_manage('players'))
) with check (
  bucket_id = 'talent-hunt-media' and (public.can_manage('gallery') or public.can_manage('players'))
);
drop policy if exists "Authorized staff delete Talent Hunt media" on storage.objects;
create policy "Authorized staff delete Talent Hunt media" on storage.objects for delete to authenticated using (
  bucket_id = 'talent-hunt-media' and (public.can_manage('gallery') or public.can_manage('players'))
);
