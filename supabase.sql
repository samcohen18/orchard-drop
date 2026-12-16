-- Orchard Drop: accounts + shared leaderboard
-- Run this once in your Supabase project: SQL Editor -> New query -> paste -> Run.
-- Safe to re-run on a live database: it only adds what is missing and never drops or empties a table.
-- When changing this file: add columns with "add column if not exists" plus a default, never drop or
-- rename one, and add new functions instead of changing what an existing one accepts or returns.

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.od_players (
  id         uuid primary key default gen_random_uuid(),
  name       text not null,
  name_key   text not null unique,          -- lower-cased name, so "Sam" and "sam" are the same player
  pass_hash  text not null,                 -- bcrypt hash, never the password itself
  best       integer not null default 0,
  best_at    timestamptz,
  created_at timestamptz not null default now()
);

alter table public.od_players add column if not exists is_admin boolean not null default false;

create table if not exists public.od_sessions (
  token_hash text primary key,              -- sha256 of the login token
  player_id  uuid not null references public.od_players(id) on delete cascade,
  created_at timestamptz not null default now()
);

create table if not exists public.od_attempts (
  name_key text not null,
  at       timestamptz not null default now()
);
create index if not exists od_attempts_idx on public.od_attempts (name_key, at);

-- One row per game played, for analytics. player_id is empty for guests;
-- device_id is a random id kept in the browser, so guests can still be counted.
create table if not exists public.od_games (
  id        bigint generated always as identity primary key,
  player_id uuid references public.od_players(id) on delete set null,
  device_id text not null default '',
  score     integer not null,
  seconds   integer not null default 0,     -- active play time for this game
  drops     integer not null default 0,
  biggest   integer not null default 0,     -- 0 = blueberry ... 11 = watermelon
  completed boolean not null default true,  -- false = restarted or left mid-game
  ended_at  timestamptz not null default now()
);
create index if not exists od_games_ended_idx on public.od_games (ended_at);

-- Lock the tables: with row level security on and no policies, the public
-- API key cannot read or write them directly. Everything goes through the
-- functions below.
alter table public.od_players  enable row level security;
alter table public.od_sessions enable row level security;
alter table public.od_attempts enable row level security;
alter table public.od_games    enable row level security;

create or replace function public.od_new_session(p_player uuid) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare t text := encode(gen_random_bytes(24), 'hex');
begin
  insert into od_sessions(token_hash, player_id) values (encode(digest(t, 'sha256'), 'hex'), p_player);
  return t;
end $$;

create or replace function public.od_register(p_name text, p_password text) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare n text := btrim(regexp_replace(coalesce(p_name, ''), '\s+', ' ', 'g')); pid uuid;
begin
  if n !~ '^[A-Za-z0-9_ ]{3,16}$' then raise exception 'Names are 3-16 letters, numbers, spaces or underscores'; end if;
  if length(coalesce(p_password, '')) < 6 or length(p_password) > 72 then raise exception 'Passwords need 6-72 characters'; end if;
  begin
    insert into od_players(name, name_key, pass_hash) values (n, lower(n), crypt(p_password, gen_salt('bf', 10))) returning id into pid;
  exception when unique_violation then raise exception 'That name is taken';
  end;
  return json_build_object('token', od_new_session(pid), 'name', n, 'best', 0);
end $$;

create or replace function public.od_login(p_name text, p_password text) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare k text := lower(btrim(regexp_replace(coalesce(p_name, ''), '\s+', ' ', 'g'))); p od_players; tries int;
begin
  -- slow down password guessing: 8 tries per name per 10 minutes
  select count(*) into tries from od_attempts where name_key = k and at > now() - interval '10 minutes';
  if tries >= 8 then return json_build_object('error', 'Too many tries. Wait a few minutes.'); end if;
  select * into p from od_players where name_key = k;
  if p.id is null or p.pass_hash <> crypt(coalesce(p_password, ''), p.pass_hash) then
    insert into od_attempts(name_key) values (k);
    return json_build_object('error', 'Wrong name or password');
  end if;
  delete from od_attempts where name_key = k;
  return json_build_object('token', od_new_session(p.id), 'name', p.name, 'best', p.best, 'admin', p.is_admin);
end $$;

-- Called once at the end of every game (signed in or not). Logs the game for
-- analytics and, for a signed-in player, updates their best score.
create or replace function public.od_game_over(p_token text, p_device text, p_score integer, p_seconds integer,
                                               p_drops integer, p_biggest integer, p_completed boolean) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare pid uuid; b int; r int;
begin
  if p_score is null or p_score < 0 or p_score > 200000 then raise exception 'Invalid score'; end if;
  if p_token is not null and p_token <> '' then
    select player_id into pid from od_sessions where token_hash = encode(digest(p_token, 'sha256'), 'hex');
  end if;
  insert into od_games(player_id, device_id, score, seconds, drops, biggest, completed)
    values (pid, left(coalesce(p_device, ''), 40), p_score, least(greatest(coalesce(p_seconds, 0), 0), 86400),
            least(greatest(coalesce(p_drops, 0), 0), 100000), least(greatest(coalesce(p_biggest, 0), 0), 11), coalesce(p_completed, true));
  if pid is null then
    return json_build_object('signed_in', false);
  end if;
  update od_players set best_at = case when p_score > best then now() else best_at end, best = greatest(best, p_score)
    where id = pid returning best into b;
  select count(*) + 1 into r from od_players where best > b;
  return json_build_object('signed_in', true, 'best', b, 'rank', r);
end $$;

-- Posts a score for a game that was already logged (player signed in after the game ended).
create or replace function public.od_post_score(p_token text, p_score integer) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare pid uuid; b int; r int;
begin
  select player_id into pid from od_sessions where token_hash = encode(digest(coalesce(p_token, ''), 'sha256'), 'hex');
  if pid is null then return json_build_object('signed_in', false); end if;
  if p_score is null or p_score < 0 or p_score > 200000 then raise exception 'Invalid score'; end if;
  update od_players set best_at = case when p_score > best then now() else best_at end, best = greatest(best, p_score)
    where id = pid returning best into b;
  select count(*) + 1 into r from od_players where best > b;
  return json_build_object('signed_in', true, 'best', b, 'rank', r);
end $$;

create or replace function public.od_logout(p_token text) returns void
language sql security definer set search_path = public, extensions as $$
  delete from od_sessions where token_hash = encode(digest(coalesce(p_token, ''), 'sha256'), 'hex');
$$;

create or replace function public.od_leaderboard(p_limit integer default 20)
returns table(name text, best integer, best_at timestamptz)
language sql stable security definer set search_path = public, extensions as $$
  select name, best, best_at from od_players where best > 0
  order by best desc, best_at asc limit least(greatest(coalesce(p_limit, 20), 1), 100);
$$;

revoke all on function public.od_new_session(uuid) from public, anon, authenticated;
grant execute on function public.od_register(text, text), public.od_login(text, text),
  public.od_game_over(text, text, integer, integer, integer, integer, boolean), public.od_post_score(text, integer), public.od_logout(text), public.od_leaderboard(integer) to anon, authenticated;

-- ---------- analytics (for you, in the Supabase dashboard; not readable with the public key) ----------
create or replace view public.od_stats_totals with (security_invoker = true) as
  select count(*)                                   as games_played,
         count(*) filter (where completed)          as games_finished,
         count(distinct device_id)                  as devices,
         (select count(*) from public.od_players)   as accounts,
         round(sum(seconds) / 3600.0, 1)            as hours_played,
         round(avg(seconds) / 60.0, 1)              as avg_minutes_per_game,
         round(avg(score))                          as avg_score,
         max(score)                                 as top_score
  from public.od_games;

create or replace view public.od_stats_daily with (security_invoker = true) as
  select (ended_at at time zone 'America/New_York')::date as day,
         count(*)                         as games_played,
         count(distinct device_id)        as devices,
         count(distinct player_id)        as signed_in_players,
         round(sum(seconds) / 60.0)       as minutes_played,
         round(avg(score))                as avg_score
  from public.od_games group by 1 order by 1 desc;

create or replace view public.od_stats_players with (security_invoker = true) as
  select p.name, p.best, count(g.id) as games_played, round(coalesce(sum(g.seconds), 0) / 60.0) as minutes_played,
         max(g.ended_at) as last_played, p.created_at as joined
  from public.od_players p left join public.od_games g on g.player_id = p.id
  group by p.id order by games_played desc;

revoke all on public.od_stats_totals, public.od_stats_daily, public.od_stats_players from anon, authenticated;

-- ---------- in-game admin dashboard ----------
-- Returns everything the dashboard shows, but only to a signed-in admin.
create or replace function public.od_admin_dashboard(p_token text) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare ok boolean;
begin
  select p.is_admin into ok from od_sessions s join od_players p on p.id = s.player_id
    where s.token_hash = encode(digest(coalesce(p_token, ''), 'sha256'), 'hex');
  if not coalesce(ok, false) then raise exception 'Admins only'; end if;
  return json_build_object(
    'totals',  (select row_to_json(t) from od_stats_totals t),
    'guests',  (select json_build_object('games', count(*), 'devices', count(distinct device_id), 'minutes', round(coalesce(sum(seconds), 0) / 60.0))
                from od_games where player_id is null),
    'players', (select coalesce(json_agg(t), '[]'::json) from (
                  select p.name, p.best, count(g.id) as games, count(g.id) filter (where g.completed) as finished,
                         round(coalesce(sum(g.seconds), 0) / 60.0) as minutes, round(avg(g.score)) as avg_score,
                         max(g.biggest) as biggest, max(g.ended_at) as last_played, p.created_at as joined
                  from od_players p left join od_games g on g.player_id = p.id
                  group by p.id order by count(g.id) desc, p.created_at) t),
    'daily',   (select coalesce(json_agg(t), '[]'::json) from (select * from od_stats_daily limit 30) t));
end $$;
grant execute on function public.od_admin_dashboard(text) to anon, authenticated;

-- TO MAKE YOURSELF THE ADMIN: create your account in the game first, then run
-- this one line here (with your own player name):
--   update public.od_players set is_admin = true where name_key = lower('YourName');
-- then sign out and back in.

-- ---------- head-to-head duel records ----------

-- One row per player per duel round: each player's own browser reports its own result.
create table if not exists public.od_duels (
  id          bigint generated always as identity primary key,
  match_id    text not null,                    -- the duel's id plus the round number
  player_id   uuid not null references public.od_players(id) on delete cascade,
  opponent    text not null default '',         -- the opponent's name as shown in the game
  my_score    integer not null,
  their_score integer not null,
  minutes     integer not null,                 -- match length: 2, 3 or 5
  result      text not null,                    -- 'won', 'lost' or 'drawn'
  played_at   timestamptz not null default now(),
  unique (match_id, player_id)
);
create index if not exists od_duels_player_idx on public.od_duels (player_id, played_at);
alter table public.od_duels enable row level security;

-- Called by the game at the end of each duel round, for a signed-in player.
create or replace function public.od_duel_result(p_token text, p_match text, p_opponent text, p_mine integer,
                                                 p_theirs integer, p_minutes integer, p_result text) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare pid uuid;
begin
  select player_id into pid from od_sessions where token_hash = encode(digest(coalesce(p_token, ''), 'sha256'), 'hex');
  if pid is null then return json_build_object('signed_in', false); end if;
  if p_mine is null or p_mine < 0 or p_mine > 200000 or p_theirs is null or p_theirs < 0 or p_theirs > 200000 then raise exception 'Invalid score'; end if;
  if p_minutes not in (2, 3, 5) then raise exception 'Invalid match length'; end if;
  if p_result not in ('won', 'lost', 'drawn') then raise exception 'Invalid result'; end if;
  insert into od_duels(match_id, player_id, opponent, my_score, their_score, minutes, result)
    values (left(coalesce(p_match, ''), 60), pid, left(coalesce(p_opponent, ''), 40), p_mine, p_theirs, p_minutes, p_result)
    on conflict (match_id, player_id) do nothing;
  return json_build_object('signed_in', true);
end $$;

-- A player's duel record, shown on the Duel screen.
create or replace function public.od_duel_record(p_name text) returns json
language sql stable security definer set search_path = public, extensions as $$
  select json_build_object('played', count(d.id), 'won', count(d.id) filter (where d.result = 'won'),
                           'lost', count(d.id) filter (where d.result = 'lost'), 'drawn', count(d.id) filter (where d.result = 'drawn'))
  from od_players p left join od_duels d on d.player_id = p.id
  where p.name_key = lower(btrim(regexp_replace(coalesce(p_name, ''), '\s+', ' ', 'g')));
$$;

-- Duels for the in-game admin dashboard: everyone's record, and the latest rounds. Admins only.
create or replace function public.od_admin_duels(p_token text) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare ok boolean;
begin
  select p.is_admin into ok from od_sessions s join od_players p on p.id = s.player_id
    where s.token_hash = encode(digest(coalesce(p_token, ''), 'sha256'), 'hex');
  if not coalesce(ok, false) then raise exception 'Admins only'; end if;
  return json_build_object(
    'players', (select coalesce(json_agg(t), '[]'::json) from (
                  select p.name, count(*) as played, count(*) filter (where d.result = 'won') as won,
                         count(*) filter (where d.result = 'lost') as lost, count(*) filter (where d.result = 'drawn') as drawn,
                         max(d.played_at) as last_duel
                  from od_duels d join od_players p on p.id = d.player_id
                  group by p.id order by count(*) filter (where d.result = 'won') desc, count(*) desc) t),
    'recent',  (select coalesce(json_agg(t), '[]'::json) from (
                  select p.name, d.opponent, d.my_score, d.their_score, d.minutes, d.result, d.played_at
                  from od_duels d join od_players p on p.id = d.player_id
                  order by d.played_at desc limit 30) t));
end $$;

grant execute on function public.od_duel_result(text, text, text, integer, integer, integer, text), public.od_duel_record(text),
  public.od_admin_duels(text) to anon, authenticated;
