-- BENITO CHURCH MEDIA STUDIO: role-based access and live-production permissions
-- Run this entire script in Supabase Dashboard > SQL Editor.
-- Create users in Authentication first. New users receive the guest role automatically.
-- Promote the first administrator using the final UPDATE statement below.

create table if not exists public.bcms_profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text,
  display_name text,
  role text not null default 'guest' check (role in ('admin','guest')),
  disabled boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create or replace function public.bcms_handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  insert into public.bcms_profiles (id, email, display_name, role)
  values (new.id, new.email, coalesce(new.raw_user_meta_data->>'full_name', split_part(coalesce(new.email,''),'@',1)), 'guest')
  on conflict (id) do update set email = excluded.email;
  return new;
end;
$$;

drop trigger if exists bcms_on_auth_user_created on auth.users;
create trigger bcms_on_auth_user_created
after insert on auth.users
for each row execute procedure public.bcms_handle_new_user();

create or replace function public.bcms_is_active_user()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.bcms_profiles p
    where p.id = auth.uid() and p.disabled = false
  );
$$;

create or replace function public.bcms_is_admin()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.bcms_profiles p
    where p.id = auth.uid() and p.role = 'admin' and p.disabled = false
  );
$$;

revoke all on function public.bcms_is_active_user() from public;
revoke all on function public.bcms_is_admin() from public;
grant execute on function public.bcms_is_active_user() to authenticated;
grant execute on function public.bcms_is_admin() to authenticated;

alter table public.bcms_profiles enable row level security;
drop policy if exists "BCMS profiles readable by owner or admin" on public.bcms_profiles;
drop policy if exists "BCMS admins manage profiles" on public.bcms_profiles;
create policy "BCMS profiles readable by owner or admin"
on public.bcms_profiles for select to authenticated
using (id = auth.uid() or public.bcms_is_admin());
create policy "BCMS admins manage profiles"
on public.bcms_profiles for update to authenticated
using (public.bcms_is_admin())
with check (public.bcms_is_admin());

create table if not exists public.bcms_activity (
  id bigint generated always as identity primary key,
  actor_id uuid not null references auth.users(id) on delete cascade,
  action text not null,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists bcms_activity_created_at_idx on public.bcms_activity(created_at desc);
alter table public.bcms_activity enable row level security;
drop policy if exists "BCMS active users log own activity" on public.bcms_activity;
drop policy if exists "BCMS admins read activity" on public.bcms_activity;
create policy "BCMS active users log own activity"
on public.bcms_activity for insert to authenticated
with check (actor_id = auth.uid() and public.bcms_is_active_user());
create policy "BCMS admins read activity"
on public.bcms_activity for select to authenticated
using (public.bcms_is_admin());

-- OBS/vMix browser overlays need anonymous read access. Only signed-in, active
-- studio users may publish. Remove previous broad prototype policies first.
alter table public.bcms_live_feed enable row level security;
do $$
declare p record;
begin
  for p in
    select policyname from pg_policies
    where schemaname = 'public' and tablename = 'bcms_live_feed'
  loop
    execute format('drop policy if exists %I on public.bcms_live_feed', p.policyname);
  end loop;
end $$;

create policy "BCMS overlays can read live feed"
on public.bcms_live_feed for select to anon, authenticated
using (true);
create policy "BCMS active users publish live feed"
on public.bcms_live_feed for insert to authenticated
with check (public.bcms_is_active_user());
create policy "BCMS active users update live feed"
on public.bcms_live_feed for update to authenticated
using (public.bcms_is_active_user())
with check (public.bcms_is_active_user());

grant select on public.bcms_live_feed to anon, authenticated;
grant insert, update on public.bcms_live_feed to authenticated;
grant select on public.bcms_profiles to authenticated;
grant update on public.bcms_profiles to authenticated;
grant insert, select on public.bcms_activity to authenticated;
grant usage, select on sequence public.bcms_activity_id_seq to authenticated;

-- Backfill users that already existed before this migration was installed.
insert into public.bcms_profiles (id, email, display_name, role)
select u.id, u.email, coalesce(u.raw_user_meta_data->>'full_name', split_part(coalesce(u.email,''),'@',1)), 'guest'
from auth.users u
on conflict (id) do nothing;

-- FIRST ADMIN BOOTSTRAP:
-- 1. Create your own user in Supabase Dashboard > Authentication > Users.
-- 2. Replace the email below with that exact email and run this statement.
-- update public.bcms_profiles set role = 'admin', disabled = false where lower(email) = lower('YOUR-ADMIN-EMAIL');
