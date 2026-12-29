-- REPS: Supabase setup.
-- Paste all of this into SQL Editor and press Run. It is safe to run more than once.

create schema if not exists private;

-- ---------- tables ----------
create table if not exists public.teams (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(name) between 1 and 18),
  code text not null unique check (code ~ '^[A-Z2-9]{6}$'),
  captain uuid,
  created_at timestamptz not null default now()
);

create table if not exists public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  name text not null check (char_length(name) between 1 and 14),
  avatar smallint not null default 0 check (avatar between 0 and 7),
  color smallint not null default 0 check (color between 0 and 7),
  gear text check (gear in ('band','shades','cap','halo','gold','crown')),
  ex text not null default 'push' check (ex in ('push','squat','pull')),
  mode text not null default 'grow' check (mode in ('grow','fixed')),
  start int not null default 25 check (start between 1 and 501),
  plan_from date not null,
  joined date not null,
  onb smallint not null default 0 check (onb between 0 and 5),
  signed text not null default '' check (char_length(signed) <= 30),
  team uuid references public.teams (id) on delete set null,
  team_at timestamptz
);
create index if not exists profiles_team on public.profiles (team);

do $$ begin
  alter table public.teams add constraint teams_captain_fk
    foreign key (captain) references public.profiles (id) on delete set null;
exception when duplicate_object then null; end $$;

create table if not exists public.checkins (
  user_id uuid not null references public.profiles (id) on delete cascade,
  day date not null,
  r int not null default 0 check (r between 0 and 2000),
  t int not null check (t between 1 and 2000),
  ex text not null check (ex in ('push','squat','pull')),
  log jsonb not null default '[]' check (jsonb_typeof(log) = 'array' and pg_column_size(log) < 16000),
  first_at timestamptz,
  done_at timestamptz,
  late boolean not null default false,
  fix uuid,
  note text not null default '' check (char_length(note) <= 200),
  photo text check (photo is null or (char_length(photo) < 120 and split_part(photo, '/', 1) = user_id::text)),
  updated_at timestamptz not null default now(),
  primary key (user_id, day)
);
create index if not exists checkins_updated on public.checkins (user_id, updated_at);

create table if not exists public.reactions (
  post_user uuid not null,
  post_day date not null,
  user_id uuid not null references public.profiles (id) on delete cascade,
  emoji text not null check (emoji in ('💪','🔥','👏','😂')),
  primary key (post_user, post_day, user_id, emoji),
  foreign key (post_user, post_day) references public.checkins (user_id, day) on delete cascade
);

create table if not exists public.comments (
  id uuid primary key default gen_random_uuid(),
  post_user uuid not null,
  post_day date not null,
  user_id uuid not null references public.profiles (id) on delete cascade,
  body text not null check (char_length(body) between 1 and 200),
  created_at timestamptz not null default now(),
  foreign key (post_user, post_day) references public.checkins (user_id, day) on delete cascade
);
create index if not exists comments_post on public.comments (post_user, post_day);

create table if not exists public.fix_requests (
  user_id uuid not null references public.profiles (id) on delete cascade,
  day date not null,
  primary key (user_id, day)
);

create or replace function private.touch() returns trigger language plpgsql set search_path = '' as $$
begin new.updated_at := clock_timestamp(); return new; end $$;
drop trigger if exists touch on public.checkins;
create trigger touch before insert or update on public.checkins for each row execute function private.touch();

-- ---------- who can see whom ----------
create or replace function private.my_team() returns uuid
language sql stable security definer set search_path = '' as
$$ select team from public.profiles where id = (select auth.uid()) $$;

create or replace function private.can_see(u uuid) returns boolean
language sql stable security definer set search_path = '' as
$$ select u = (select auth.uid()) or exists (
     select 1 from public.profiles a join public.profiles b on a.team = b.team
     where a.id = (select auth.uid()) and b.id = u) $$;

create or replace function private.is_captain_of(u uuid) returns boolean
language sql stable security definer set search_path = '' as
$$ select exists (
     select 1 from public.profiles p join public.teams t on t.id = p.team
     where p.id = u and t.captain = (select auth.uid())) $$;

revoke all on all functions in schema private from public;
grant usage on schema private to authenticated;
grant execute on function private.my_team(), private.can_see(uuid), private.is_captain_of(uuid) to authenticated;

alter table public.teams enable row level security;
alter table public.profiles enable row level security;
alter table public.checkins enable row level security;
alter table public.reactions enable row level security;
alter table public.comments enable row level security;
alter table public.fix_requests enable row level security;

revoke all on public.teams, public.profiles, public.checkins, public.reactions, public.comments, public.fix_requests from anon, authenticated;
grant select on public.teams, public.profiles, public.checkins, public.reactions, public.comments, public.fix_requests to authenticated;
-- Team, captain fixes and reps are only changed through the functions below.
grant insert (id, name, avatar, color, gear, ex, mode, start, plan_from, joined, onb, signed) on public.profiles to authenticated;
grant update (name, avatar, color, gear, ex, mode, start, plan_from, onb, signed) on public.profiles to authenticated;
grant update (note, photo) on public.checkins to authenticated;
grant insert, delete on public.reactions, public.fix_requests to authenticated;
grant insert (id, post_user, post_day, user_id, body), delete on public.comments to authenticated;

drop policy if exists see on public.teams;
create policy see on public.teams for select to authenticated using (id = (select private.my_team()));

drop policy if exists see on public.profiles;
create policy see on public.profiles for select to authenticated
  using (id = (select auth.uid()) or team = (select private.my_team()));
drop policy if exists make on public.profiles;
create policy make on public.profiles for insert to authenticated
  with check (id = (select auth.uid()) and joined between current_date - 1 and current_date + 1);
drop policy if exists edit on public.profiles;
create policy edit on public.profiles for update to authenticated
  using (id = (select auth.uid())) with check (id = (select auth.uid()));

drop policy if exists see on public.checkins;
create policy see on public.checkins for select to authenticated using (private.can_see(user_id));
drop policy if exists edit on public.checkins;
create policy edit on public.checkins for update to authenticated
  using (user_id = (select auth.uid())) with check (user_id = (select auth.uid()));

drop policy if exists see on public.reactions;
create policy see on public.reactions for select to authenticated using (private.can_see(post_user));
drop policy if exists make on public.reactions;
create policy make on public.reactions for insert to authenticated
  with check (user_id = (select auth.uid()) and private.can_see(post_user));
drop policy if exists remove on public.reactions;
create policy remove on public.reactions for delete to authenticated using (user_id = (select auth.uid()));

drop policy if exists see on public.comments;
create policy see on public.comments for select to authenticated using (private.can_see(post_user));
drop policy if exists make on public.comments;
create policy make on public.comments for insert to authenticated
  with check (user_id = (select auth.uid()) and private.can_see(post_user));
drop policy if exists remove on public.comments;
create policy remove on public.comments for delete to authenticated using (user_id = (select auth.uid()));

drop policy if exists see on public.fix_requests;
create policy see on public.fix_requests for select to authenticated using (private.can_see(user_id));
drop policy if exists make on public.fix_requests;
create policy make on public.fix_requests for insert to authenticated with check (user_id = (select auth.uid()));
drop policy if exists remove on public.fix_requests;
create policy remove on public.fix_requests for delete to authenticated
  using (user_id = (select auth.uid()) or private.is_captain_of(user_id));

-- ---------- actions ----------
-- Save your own day. 7 days back is allowed so reps done with no signal can still arrive.
create or replace function public.save_day(p_day date, p_r int, p_t int, p_ex text, p_log jsonb, p_first timestamptz, p_done timestamptz, p_late boolean)
returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := auth.uid();
begin
  if me is null then raise exception 'Not signed in'; end if;
  if p_day < current_date - 7 or p_day > current_date + 1 then raise exception 'That day is closed'; end if;
  if p_day < (select joined from public.profiles where id = me) then raise exception 'Before you joined'; end if;
  if p_r > p_t or (p_done is not null and p_r < p_t) then raise exception 'Reps do not match'; end if;
  insert into public.checkins as c (user_id, day, r, t, ex, log, first_at, done_at, late)
  values (me, p_day, p_r, p_t, p_ex, p_log, p_first, case when p_done is null then null else least(p_done, now()) end, coalesce(p_late, false))
  on conflict (user_id, day) do update
    set r = excluded.r, t = excluded.t, ex = excluded.ex, log = excluded.log, first_at = excluded.first_at, done_at = excluded.done_at, late = excluded.late
    where c.fix is null;
  if p_done is null then
    delete from public.reactions where post_user = me and post_day = p_day;
    delete from public.comments where post_user = me and post_day = p_day;
  end if;
end $$;

create or replace function public.leave_team() returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := auth.uid(); tid uuid; nxt uuid;
begin
  select team into tid from public.profiles where id = me;
  if tid is null then return; end if;
  perform 1 from public.teams where id = tid for update;
  update public.profiles set team = null, team_at = null where id = me;
  delete from public.fix_requests where user_id = me;
  select id into nxt from public.profiles where team = tid order by team_at limit 1;
  if nxt is null then delete from public.teams where id = tid;
  else update public.teams set captain = nxt where id = tid and (captain = me or captain is null); end if;
end $$;

create or replace function public.create_team(p_name text) returns uuid language plpgsql security definer set search_path = '' as $$
declare me uuid := auth.uid(); tid uuid; c text; b bytea;
begin
  if not exists (select 1 from public.profiles where id = me) then raise exception 'No player'; end if;
  perform public.leave_team();
  loop
    b := uuid_send(gen_random_uuid()); c := '';
    for i in 0..5 loop c := c || substr('ABCDEFGHJKLMNPQRSTUVWXYZ23456789', get_byte(b, i) % 32 + 1, 1); end loop;
    begin
      insert into public.teams (name, code, captain) values (upper(trim(p_name)), c, me) returning id into tid;
      exit;
    exception when unique_violation then null; end;
  end loop;
  update public.profiles set team = tid, team_at = now(), onb = 5 where id = me;
  return tid;
end $$;

create or replace function public.join_team(p_code text) returns uuid language plpgsql security definer set search_path = '' as $$
declare me uuid := auth.uid(); tid uuid;
begin
  if not exists (select 1 from public.profiles where id = me) then raise exception 'No player'; end if;
  select id into tid from public.teams where code = upper(trim(p_code)) for update;
  if tid is null then raise exception 'No team with that code.'; end if;
  if exists (select 1 from public.profiles where id = me and team = tid) then raise exception 'You are already on that team.'; end if;
  if (select count(*) from public.profiles where team = tid) >= 10 then raise exception 'That team is full.'; end if;
  perform public.leave_team();
  update public.profiles set team = tid, team_at = now(), onb = 5 where id = me;
  return tid;
end $$;

-- Captain only: rename, hand over, remove a player.
create or replace function public.rename_team(p_name text) returns void language plpgsql security definer set search_path = '' as $$
begin
  update public.teams set name = upper(trim(p_name)) where captain = auth.uid() and id = private.my_team();
  if not found then raise exception 'Only the captain can do this.'; end if;
end $$;

create or replace function public.make_captain(p_user uuid) returns void language plpgsql security definer set search_path = '' as $$
begin
  if not private.is_captain_of(p_user) then raise exception 'Only the captain can do this.'; end if;
  update public.teams set captain = p_user where id = private.my_team() and captain = auth.uid();
end $$;

create or replace function public.kick(p_user uuid) returns void language plpgsql security definer set search_path = '' as $$
begin
  if p_user = auth.uid() or not private.is_captain_of(p_user) then raise exception 'Only the captain can do this.'; end if;
  update public.profiles set team = null, team_at = null where id = p_user;
  delete from public.fix_requests where user_id = p_user;
end $$;

-- Fill in a missed day: your captain, or yourself when you play solo. Adds no reps.
create or replace function public.fix_day(p_user uuid, p_day date, p_t int) returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := auth.uid(); p public.profiles;
begin
  select * into p from public.profiles where id = p_user;
  if p.id is null or not (private.is_captain_of(p_user) or (p_user = me and p.team is null)) then raise exception 'Only the captain can do this.'; end if;
  if p_day < p.joined or p_day >= current_date then raise exception 'That day cannot be filled in.'; end if;
  insert into public.checkins as c (user_id, day, r, t, ex, done_at, fix)
  values (p_user, p_day, 0, p_t, p.ex, now(), me)
  on conflict (user_id, day) do update set r = 0, log = '[]', first_at = null, late = false, done_at = now(), fix = me where c.done_at is null;
  delete from public.fix_requests where user_id = p_user and day = p_day;
end $$;

create or replace function public.delete_me() returns void language plpgsql security definer set search_path = '' as $$
begin
  if auth.uid() is null then raise exception 'Not signed in'; end if;
  perform public.leave_team();
  delete from auth.users where id = auth.uid();
end $$;

do $$ declare f text; begin
  foreach f in array array['save_day(date,int,int,text,jsonb,timestamptz,timestamptz,boolean)','leave_team()','create_team(text)','join_team(text)','rename_team(text)','make_captain(uuid)','kick(uuid)','fix_day(uuid,date,int)','delete_me()'] loop
    execute 'revoke all on function public.' || f || ' from public, anon';
    execute 'grant execute on function public.' || f || ' to authenticated';
  end loop;
end $$;

-- Repair: an earlier version of save_day marked unfinished days as done.
update public.checkins set done_at = null, late = false where done_at is not null and fix is null and r < t;

-- ---------- photos: private, JPEG only, 1 MB each ----------
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('photos', 'photos', false, 1048576, array['image/jpeg'])
on conflict (id) do update set public = false, file_size_limit = 1048576, allowed_mime_types = array['image/jpeg'];

create or replace function private.can_see_file(n text) returns boolean
language plpgsql stable security definer set search_path = '' as $$
begin return private.can_see(split_part(n, '/', 1)::uuid);
exception when invalid_text_representation then return false; end $$;
revoke all on function private.can_see_file(text) from public;
grant execute on function private.can_see_file(text) to authenticated;

drop policy if exists reps_photo_see on storage.objects;
create policy reps_photo_see on storage.objects for select to authenticated
  using (bucket_id = 'photos' and private.can_see_file(name));
drop policy if exists reps_photo_add on storage.objects;
create policy reps_photo_add on storage.objects for insert to authenticated
  with check (bucket_id = 'photos' and split_part(name, '/', 1) = (select auth.uid())::text);
drop policy if exists reps_photo_del on storage.objects;
create policy reps_photo_del on storage.objects for delete to authenticated
  using (bucket_id = 'photos' and split_part(name, '/', 1) = (select auth.uid())::text);

-- ---------- live updates ----------
do $$ declare t text; begin
  foreach t in array array['teams','profiles','checkins','reactions','comments','fix_requests'] loop
    begin execute format('alter publication supabase_realtime add table public.%I', t);
    exception when duplicate_object then null; end;
  end loop;
end $$;

notify pgrst, 'reload schema';
select 'REPS setup done' as result;
