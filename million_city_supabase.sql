-- Run once in the SQL Editor of your own Supabase project.
-- Under Authentication > Providers enable Anonymous Sign-Ins.
-- A visitor receives a persistent anonymous auth user for this browser session.
create table if not exists public.city_buildings (
 building_id integer primary key check (building_id between 1 and 80),
 user_id uuid not null unique references auth.users(id) on delete cascade,
 display_name text not null check (
  char_length(display_name) between 2 and 18
  and display_name !~ '[[:cntrl:]<>]' 
 ),
 created_at timestamptz not null default now()
);
alter table public.city_buildings enable row level security;
revoke all on public.city_buildings from anon, authenticated;
grant select on public.city_buildings to anon, authenticated;
drop policy if exists "Anyone can see public building names" on public.city_buildings;
create policy "Anyone can see public building names" on public.city_buildings
 for select to anon, authenticated using (true);

create or replace function public.claim_city_building(p_building_id integer,p_display_name text)
returns integer language plpgsql security definer set search_path = '' as $$
declare clean text;
begin
 if auth.uid() is null then raise exception 'Sign-in required'; end if;
 if p_building_id is null or p_building_id < 1 or p_building_id > 80 then
   raise exception 'Invalid building';
 end if;
 clean := btrim(regexp_replace(coalesce(p_display_name,''),'\s+',' ','g'));
 if char_length(clean) < 2 or char_length(clean) > 18 or clean ~ '[[:cntrl:]<>]'  then
   raise exception 'Invalid name';
 end if;
 if exists(select 1 from public.city_buildings where user_id=auth.uid()) then
   raise exception 'Only one building per account';
 end if;
 insert into public.city_buildings(building_id,user_id,display_name)
 values(p_building_id,auth.uid(),clean);
 return p_building_id;
exception when unique_violation then
 raise exception 'Building occupied or account already has one';
end $$;
revoke all on function public.claim_city_building(integer,text) from public, anon;
grant execute on function public.claim_city_building(integer,text) to authenticated;
-- Optional: enable rate limiting / CAPTCHA for anonymous auth in your project.
-- Caution: one building per anonymous account/browser, not a verified unique person.
-- Admin moderation is required to remove offensive public names.
