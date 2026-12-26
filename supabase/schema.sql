-- 단어카드 연습장 (wordcard-practice) Supabase schema
-- Tables + RPC functions; direct table access from anon is closed by RLS + revoke.
-- NOTE: no default teacher code is seeded here. The teacher master code is set privately
-- in the Supabase Dashboard (app_settings.teacher_code, 16+ random characters).
create extension if not exists pgcrypto;

create table if not exists public.app_settings (
  key text primary key,
  value text not null
);

create table if not exists public.students (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  student_code text unique not null,
  parent_code text unique not null,
  active boolean not null default true,
  created_at timestamptz not null default now()
);

-- B-05: 사람이 읽기 쉬운 코드 형식(학생: 이름+4자리 숫자 예 '장영성9172', 학부모: 이름+부모+4자리 숫자 예 '장영성부모4821')
-- 4~40자, 공백 없음, 학생/학부모 코드 서로 다름 + 네 방향 유일성 보장
alter table public.students drop constraint if exists students_student_code_format;
alter table public.students add constraint students_student_code_format
  check (char_length(student_code) between 4 and 40 and student_code !~ '\s');
alter table public.students drop constraint if exists students_parent_code_format;
alter table public.students add constraint students_parent_code_format
  check (char_length(parent_code) between 4 and 40 and parent_code !~ '\s');
alter table public.students drop constraint if exists students_codes_differ;
alter table public.students add constraint students_codes_differ
  check (student_code <> parent_code);

create or replace function public._wc_students_code_guard()
returns trigger language plpgsql set search_path = public as $$
begin
  new.name := trim(coalesce(new.name, ''));
  new.student_code := normalize(upper(trim(coalesce(new.student_code, ''))), NFC);
  new.parent_code := normalize(upper(trim(coalesce(new.parent_code, ''))), NFC);
  if new.name = '' then raise exception 'NAME_REQUIRED'; end if;
  if length(new.name) > 80 then raise exception 'NAME_TOO_LONG'; end if;
  if char_length(new.student_code) < 4 or char_length(new.student_code) > 40 or new.student_code ~ '\s' then raise exception 'INVALID_STUDENT_CODE_FORMAT'; end if;
  if char_length(new.parent_code) < 4 or char_length(new.parent_code) > 40 or new.parent_code ~ '\s' then raise exception 'INVALID_PARENT_CODE_FORMAT'; end if;
  if new.student_code = new.parent_code then raise exception 'CODE_DUPLICATE'; end if;
  if exists(
    select 1 from public.students s
     where s.id <> new.id
       and (s.student_code in (new.student_code, new.parent_code)
            or s.parent_code in (new.student_code, new.parent_code))
  ) then raise exception 'CODE_DUPLICATE'; end if;
  return new;
end $$;
drop trigger if exists students_code_guard on public.students;
create trigger students_code_guard
  before insert or update of student_code, parent_code, name on public.students
  for each row execute function public._wc_students_code_guard();

create table if not exists public.test_logs (
  id uuid primary key default gen_random_uuid(),
  student_id uuid not null references public.students(id) on delete cascade,
  student_code text not null,
  client_tx_id text,
  t bigint not null,
  src text not null default '',
  type text not null,
  n integer not null default 0,
  correct integer not null default 0,
  wrong jsonb not null default '[]'::jsonb,
  retry boolean not null default false,
  created_at timestamptz not null default now()
);
alter table public.test_logs add column if not exists client_tx_id text;
create index if not exists test_logs_student_idx on public.test_logs(student_id, t);
create unique index if not exists test_logs_student_tx_uidx
  on public.test_logs(student_id, client_tx_id) where client_tx_id is not null;

create table if not exists public.student_words (
  student_id uuid not null references public.students(id) on delete cascade,
  word_key text not null,
  word text not null,
  meaning text not null default '',
  wrong integer not null default 0,
  correct integer not null default 0,
  ok boolean not null default true,
  updated_at timestamptz not null default now(),
  primary key (student_id, word_key)
);

-- B-04: server-side login rate limit state
create table if not exists public.login_attempts (
  bucket text primary key,
  fail_count int not null default 0,
  locked_until timestamptz,
  updated_at timestamptz not null default now()
);
create index if not exists login_attempts_updated_idx on public.login_attempts(updated_at);

-- 12레벨 단어장(9,600단어) 선생님 뜻 검수: 단어 id별 뜻/보조 뜻 override.
-- 공개 읽기는 RPC(wordcard_get_word_overrides)로만, 쓰기는 선생님 코드 확인 RPC로만 허용한다.
create table if not exists public.word_overrides (
  word_id integer primary key,
  meaning text,
  alt jsonb,
  reviewed boolean not null default false,
  updated_at timestamptz not null default now(),
  constraint word_overrides_word_id_range check (word_id between 1 and 100000),
  constraint word_overrides_meaning_len check (meaning is null or char_length(meaning) <= 300),
  constraint word_overrides_alt_shape check (alt is null or (jsonb_typeof(alt) = 'array' and jsonb_array_length(alt) <= 8))
);
-- R3-04: override를 단어 id 뿐 아니라 철자(word)에도 묶는다 (기존 행 호환을 위해 nullable).
alter table public.word_overrides add column if not exists word text;
alter table public.word_overrides drop constraint if exists word_overrides_word_len;
alter table public.word_overrides add constraint word_overrides_word_len check (word is null or char_length(word) <= 120);

alter table public.app_settings enable row level security;
alter table public.students enable row level security;
alter table public.test_logs enable row level security;
alter table public.student_words enable row level security;
alter table public.login_attempts enable row level security;
alter table public.word_overrides enable row level security;

revoke all on public.app_settings, public.students, public.test_logs, public.student_words, public.login_attempts, public.word_overrides from anon, authenticated;
grant all on public.app_settings, public.students, public.test_logs, public.student_words, public.login_attempts, public.word_overrides to service_role;

-- N-01/R3-01: 요청 헤더(x-forwarded-for)에서 접속 IP 추출. 없거나 형식이 이상하면 'unknown'.
create or replace function public._wc_client_ip()
returns text language plpgsql stable set search_path = public as $$
declare
  v_hdrs jsonb;
  v_xff text;
begin
  begin
    v_hdrs := current_setting('request.headers', true)::jsonb;
  exception when others then
    v_hdrs := null;
  end;
  v_xff := trim(split_part(coalesce(v_hdrs ->> 'x-forwarded-for', ''), ',', 1));
  if v_xff <> '' and length(v_xff) <= 64 then return v_xff; end if;
  return 'unknown';
end $$;

-- R3-03: 선생님 코드 확인. 틀리면 'ip:' 버킷과 'global:teacher' 버킷(최근 1분 창)에 실패를 기록한다.
-- 주의: 호출하는 teacher RPC들은 실패 시 예외를 던지지 않고 response.status=401로 정상 반환한다.
--       (예외를 던지면 트랜잭션이 롤백되어 이 실패 기록까지 사라지기 때문)
create or replace function public._wc_teacher_ok(p_code text)
returns boolean language plpgsql volatile security definer set search_path = public as $$
declare
  c text := upper(trim(coalesce(p_code, '')));
  v_ip_bucket text := 'ip:' || public._wc_client_ip();
  v_gl_bucket text := 'global:teacher';
  v_la public.login_attempts%rowtype;
begin
  if exists(
    select 1 from public.app_settings
    where key = 'teacher_code' and value = c
  ) then
    return true;
  end if;

  -- 이미 잠긴 버킷이면 추가 기록 없이 차단
  if exists(
    select 1 from public.login_attempts
     where bucket in (v_ip_bucket, v_gl_bucket)
       and locked_until is not null and locked_until > now()
  ) then
    return false;
  end if;

  -- IP 버킷: 최근 1분 내 10회 초과 실패 시 60초 잠금
  insert into public.login_attempts(bucket, fail_count, locked_until, updated_at)
  values (v_ip_bucket, 1, null, now())
  on conflict (bucket) do update
    set fail_count = case when public.login_attempts.updated_at < now() - interval '1 minute'
                            or (public.login_attempts.locked_until is not null and public.login_attempts.locked_until <= now())
                          then 1 else public.login_attempts.fail_count + 1 end,
        locked_until = null,
        updated_at = now()
  returning * into v_la;
  if v_la.fail_count > 10 then
    update public.login_attempts
       set locked_until = now() + interval '60 seconds', updated_at = now()
     where bucket = v_ip_bucket;
    return false;
  end if;

  -- 전역 버킷: 최근 1분 내 25회 초과 실패 시 60초 잠금
  insert into public.login_attempts(bucket, fail_count, locked_until, updated_at)
  values (v_gl_bucket, 1, null, now())
  on conflict (bucket) do update
    set fail_count = case when public.login_attempts.updated_at < now() - interval '1 minute'
                            or (public.login_attempts.locked_until is not null and public.login_attempts.locked_until <= now())
                          then 1 else public.login_attempts.fail_count + 1 end,
        locked_until = null,
        updated_at = now()
  returning * into v_la;
  if v_la.fail_count > 25 then
    update public.login_attempts
       set locked_until = now() + interval '60 seconds', updated_at = now()
     where bucket = v_gl_bucket;
    return false;
  end if;

  return false;
end $$;

-- B-04 + N-01/R3-01: wordcard_login with server-side lockout
--   - 코드별 버킷('code:...'): 5회 연속 실패 -> 30초 잠금 (기존)
--   - IP 버킷('ip:...'): 최근 1분 내 10회 초과 실패 -> 60초 잠금
--   - 전역 버킷('global:login'): 최근 1분 내 25회 초과 실패 -> 60초 잠금
--   - 시도할 때마다 1일 이상 지난 login_attempts 행을 정리한다.
-- locked/retry_after columns
drop function if exists public.wordcard_login(text);
create function public.wordcard_login(p_code text)
returns table(id uuid, name text, role text, active boolean, locked boolean, retry_after integer)
language plpgsql security definer set search_path = public as $$
declare
  c text := upper(trim(coalesce(p_code, '')));
  b text;
  la public.login_attempts%rowtype;
  v_lock public.login_attempts%rowtype;
  v_ip_bucket text := 'ip:' || public._wc_client_ip();
  v_gl_bucket text := 'global:login';
  v_wait int := 0;
  v_code_locked boolean := false;
  v_ip_locked boolean := false;
  v_gl_locked boolean := false;
begin
  -- N-01: 테이블 무한 증식 방지 - 1일 이상 지난 시도 기록 삭제
  delete from public.login_attempts where updated_at < now() - interval '1 day';

  if c = '' then return; end if;

  -- IP / 전역 잠금 확인
  select * into v_lock from public.login_attempts
   where bucket in (v_ip_bucket, v_gl_bucket)
     and locked_until is not null and locked_until > now()
   order by locked_until desc limit 1;
  if v_lock.bucket is not null then
    v_wait := greatest(1, ceil(extract(epoch from (v_lock.locked_until - now())))::int);
    return query select null::uuid, null::text, null::text, null::boolean, true, v_wait;
    return;
  end if;

  b := 'code:' || left(c, 64);

  select * into la from public.login_attempts where bucket = b for update;
  if la.bucket is not null and la.locked_until is not null and la.locked_until > now() then
    v_wait := greatest(1, ceil(extract(epoch from (la.locked_until - now())))::int);
    return query select null::uuid, null::text, null::text, null::boolean, true, v_wait;
    return;
  end if;

  if exists(select 1 from public.app_settings where key = 'teacher_code' and value = c) then
    delete from public.login_attempts where bucket = b;
    return query select null::uuid, '선생님'::text, 'teacher'::text, true, false, 0;
    return;
  end if;

  return query
    select s.id, s.name, 'student'::text, s.active, false, 0
      from public.students s where s.student_code = c;
  if found then
    delete from public.login_attempts where bucket = b;
    return;
  end if;

  return query
    select s.id, s.name, 'parent'::text, s.active, false, 0
      from public.students s where s.parent_code = c;
  if found then
    delete from public.login_attempts where bucket = b;
    return;
  end if;

  -- Failed attempt: 코드별 버킷 - 연속 실패를 세고 5회에서 30초 잠금
  if la.bucket is null then
    insert into public.login_attempts(bucket, fail_count, locked_until, updated_at)
    values (b, 1, null, now());
  elsif la.locked_until is not null then
    -- previous lock already expired
    update public.login_attempts
       set fail_count = 1, locked_until = null, updated_at = now()
     where bucket = b;
  else
    update public.login_attempts
       set fail_count = la.fail_count + 1, updated_at = now()
     where bucket = b;
  end if;

  select * into la from public.login_attempts where bucket = b;
  if la.fail_count >= 5 then
    update public.login_attempts
       set locked_until = now() + interval '30 seconds', updated_at = now()
     where bucket = b;
    v_code_locked := true;
  end if;

  -- IP 버킷 - 최근 1분 창에서 10회 초과 시 60초 잠금
  insert into public.login_attempts(bucket, fail_count, locked_until, updated_at)
  values (v_ip_bucket, 1, null, now())
  on conflict (bucket) do update
    set fail_count = case when public.login_attempts.updated_at < now() - interval '1 minute'
                            or (public.login_attempts.locked_until is not null and public.login_attempts.locked_until <= now())
                          then 1 else public.login_attempts.fail_count + 1 end,
        locked_until = null,
        updated_at = now()
  returning * into v_lock;
  if v_lock.fail_count > 10 then
    update public.login_attempts
       set locked_until = now() + interval '60 seconds', updated_at = now()
     where bucket = v_ip_bucket;
    v_ip_locked := true;
  end if;

  -- 전역 버킷 - 최근 1분 창에서 25회 초과 시 60초 잠금
  insert into public.login_attempts(bucket, fail_count, locked_until, updated_at)
  values (v_gl_bucket, 1, null, now())
  on conflict (bucket) do update
    set fail_count = case when public.login_attempts.updated_at < now() - interval '1 minute'
                            or (public.login_attempts.locked_until is not null and public.login_attempts.locked_until <= now())
                          then 1 else public.login_attempts.fail_count + 1 end,
        locked_until = null,
        updated_at = now()
  returning * into v_lock;
  if v_lock.fail_count > 25 then
    update public.login_attempts
       set locked_until = now() + interval '60 seconds', updated_at = now()
     where bucket = v_gl_bucket;
    v_gl_locked := true;
  end if;

  if v_ip_locked or v_gl_locked then
    return query select null::uuid, null::text, null::text, null::boolean, true, 60;
    return;
  end if;
  if v_code_locked then
    return query select null::uuid, null::text, null::text, null::boolean, true, 30;
    return;
  end if;
end $$;

-- B-11: only active students (student_code or parent_code) can read logs; includes client tx id
create or replace function public.wordcard_get_log(p_code text)
returns jsonb language plpgsql stable security definer set search_path = public as $$
declare c text := upper(trim(coalesce(p_code, ''))); sid uuid;
begin
  select s.id into sid from public.students s
   where s.active = true and (s.student_code = c or s.parent_code = c)
   order by (s.student_code = c) desc limit 1;
  if sid is null then return null; end if;
  return jsonb_build_object(
    'tests', coalesce((
      select jsonb_agg(jsonb_build_object('id', l.id, 'tx', l.client_tx_id, 't', l.t, 'src', l.src, 'type', l.type, 'n', l.n, 'right', l.correct, 'wrong', l.wrong, 'retry', l.retry) order by l.t asc, l.created_at asc)
      from public.test_logs l where l.student_id = sid), '[]'::jsonb),
    'words', coalesce((
      select jsonb_object_agg(w.word_key, jsonb_build_object('w', w.word, 'm', w.meaning, 'wrong', w.wrong, 'right', w.correct, 'ok', w.ok))
      from public.student_words w where w.student_id = sid), '{}'::jsonb)
  );
end $$;

-- B-03/B-06: idempotent add (client_tx_id) + strict server-side payload validation
drop function if exists public.wordcard_add_test(text, bigint, text, text, integer, integer, jsonb, boolean);
drop function if exists public.wordcard_add_test(text, bigint, text, text, integer, integer, jsonb, boolean, text);
create function public.wordcard_add_test(
  p_code text, p_t bigint, p_src text, p_type text, p_n integer, p_right integer, p_wrong jsonb, p_retry boolean,
  p_client_tx_id text default null
) returns uuid language plpgsql security definer set search_path = public as $$
declare
  c text := upper(trim(coalesce(p_code, '')));
  sid uuid; sc text; lid uuid;
  v_type text; v_src text; v_wrong jsonb; v_t bigint; v_tx text;
begin
  select s.id, s.student_code into sid, sc from public.students s
   where s.student_code = c and s.active = true;
  if sid is null then raise exception 'INVALID_OR_INACTIVE_CODE'; end if;

  v_type := lower(trim(coalesce(p_type, '')));
  if v_type not in ('mc', 'spell', 'spellstudy', 'flash') then raise exception 'INVALID_TYPE'; end if;
  if p_n is null or p_n < 1 or p_n > 200 then raise exception 'INVALID_N'; end if;
  if p_right is null or p_right < 0 or p_right > p_n then raise exception 'INVALID_RIGHT'; end if;
  v_wrong := coalesce(p_wrong, '[]'::jsonb);
  if jsonb_typeof(v_wrong) <> 'array' then raise exception 'INVALID_WRONG'; end if;
  if jsonb_array_length(v_wrong) > 200 or jsonb_array_length(v_wrong) > p_n then raise exception 'INVALID_WRONG'; end if;
  if exists(
    select 1 from jsonb_array_elements(v_wrong) e
     where jsonb_typeof(e) <> 'string' or length(e #>> '{}') > 80
  ) then raise exception 'INVALID_WRONG'; end if;

  v_src := left(trim(coalesce(p_src, '')), 120);
  v_t := coalesce(p_t, (extract(epoch from now()) * 1000)::bigint);
  -- reasonable timestamp bounds: 2000-01-01 .. now + 1 day
  if v_t < 946684800000 or v_t > (extract(epoch from now()) * 1000)::bigint + 86400000 then
    raise exception 'INVALID_T';
  end if;

  v_tx := nullif(left(trim(coalesce(p_client_tx_id, '')), 64), '');
  if v_tx is not null and v_tx !~ '^[A-Za-z0-9-]{8,64}$' then raise exception 'INVALID_TX'; end if;

  if v_tx is not null then
    select l.id into lid from public.test_logs l
     where l.student_id = sid and l.client_tx_id = v_tx;
    if lid is not null then return lid; end if;
  end if;

  begin
    insert into public.test_logs(student_id, student_code, client_tx_id, t, src, type, n, correct, wrong, retry)
    values (sid, sc, v_tx, v_t, v_src, v_type, p_n, p_right, v_wrong, coalesce(p_retry, false))
    returning id into lid;
  exception when unique_violation then
    if v_tx is null then raise; end if;
    select l.id into lid from public.test_logs l
     where l.student_id = sid and l.client_tx_id = v_tx;
    if lid is null then raise; end if;
  end;

  delete from public.test_logs where student_id = sid and id not in (
    select id from public.test_logs where student_id = sid order by t desc, created_at desc limit 200
  );
  return lid;
end $$;

create or replace function public.wordcard_save_word(
  p_code text, p_key text, p_word text, p_meaning text, p_wrong integer, p_right integer, p_ok boolean
) returns void language plpgsql security definer set search_path = public as $$
declare sid uuid; v_key text := lower(trim(coalesce(p_key, '')));
begin
  select s.id into sid from public.students s where s.student_code = upper(trim(coalesce(p_code, ''))) and s.active = true;
  if sid is null then raise exception 'INVALID_OR_INACTIVE_CODE'; end if;
  if v_key = '' or length(v_key) > 120 or length(coalesce(p_word, '')) > 120 or length(coalesce(p_meaning, '')) > 300 then
    raise exception 'INVALID_WORD';
  end if;
  if coalesce(p_wrong, 0) < 0 or coalesce(p_right, 0) < 0 or coalesce(p_wrong, 0) > 100000 or coalesce(p_right, 0) > 100000 then
    raise exception 'INVALID_WORD';
  end if;
  -- N-03: 학생당 student_words 행 수 상한(12,000). 기존 word_key 갱신은 항상 허용하고 새 단어만 제한.
  perform pg_advisory_xact_lock(hashtextextended('student_words:' || sid::text, 0));
  if not exists(select 1 from public.student_words w where w.student_id = sid and w.word_key = v_key)
     and (select count(*) from public.student_words w where w.student_id = sid) >= 12000 then
    raise exception 'LIMIT_EXCEEDED';
  end if;
  insert into public.student_words(student_id, word_key, word, meaning, wrong, correct, ok, updated_at)
  values (sid, v_key, p_word, coalesce(p_meaning, ''), coalesce(p_wrong, 0), coalesce(p_right, 0), coalesce(p_ok, true), now())
  on conflict (student_id, word_key) do update
    set word = excluded.word, meaning = excluded.meaning, wrong = excluded.wrong,
        correct = excluded.correct, ok = excluded.ok, updated_at = now();
end $$;

-- B-06: log clearing is teacher-only and targets one student by student_code
drop function if exists public.wordcard_clear_log(text);
drop function if exists public.wordcard_clear_log(text, text);
create function public.wordcard_clear_log(p_teacher_code text, p_student_code text)
returns void language plpgsql security definer set search_path = public as $$
declare sid uuid;
begin
  if not public._wc_teacher_ok(p_teacher_code) then
    perform set_config('response.status', '401', true);
    return;
  end if;
  select s.id into sid from public.students s
   where s.student_code = upper(trim(coalesce(p_student_code, '')));
  if sid is null then raise exception 'INVALID_STUDENT_CODE'; end if;
  delete from public.test_logs where student_id = sid;
  delete from public.student_words where student_id = sid;
end $$;

-- B-08: teacher list returns aggregated summary stats instead of full logs
drop function if exists public.wordcard_teacher_list(text);
create function public.wordcard_teacher_list(p_teacher_code text)
returns table(id uuid, name text, student_code text, parent_code text, active boolean, created_at timestamptz,
              test_count integer, avg_score integer, wrong_count integer)
language plpgsql volatile security definer set search_path = public as $$
begin
  -- R3-03: 실패 기록이 커밋되도록 예외 대신 401 상태로 정상 반환 (그래서 volatile)
  if not public._wc_teacher_ok(p_teacher_code) then
    perform set_config('response.status', '401', true);
    return;
  end if;
  return query
    select s.id, s.name, s.student_code, s.parent_code, s.active, s.created_at,
           coalesce(t.test_count, 0)::int,
           coalesce(t.avg_score, 0)::int,
           coalesce(w.wrong_count, 0)::int
      from public.students s
      left join (
        select l.student_id,
               count(*)::int as test_count,
               coalesce(round(avg(case when l.n > 0 then l.correct::numeric * 100.0 / l.n else 0 end)), 0)::int as avg_score
          from public.test_logs l
         group by l.student_id
      ) t on t.student_id = s.id
      left join (
        select sw.student_id,
               (count(*) filter (where sw.ok = false))::int as wrong_count
          from public.student_words sw
         group by sw.student_id
      ) w on w.student_id = s.id
     order by s.created_at asc;
end $$;

-- B-08: full logs for one selected student
create or replace function public.wordcard_teacher_student_log(p_teacher_code text, p_student_id uuid)
returns jsonb language plpgsql volatile security definer set search_path = public as $$
declare sid uuid;
begin
  if not public._wc_teacher_ok(p_teacher_code) then
    perform set_config('response.status', '401', true);
    return null;
  end if;
  select s.id into sid from public.students s where s.id = p_student_id;
  if sid is null then return null; end if;
  return jsonb_build_object(
    'tests', coalesce((
      select jsonb_agg(jsonb_build_object('id', l.id, 'tx', l.client_tx_id, 't', l.t, 'src', l.src, 'type', l.type, 'n', l.n, 'right', l.correct, 'wrong', l.wrong, 'retry', l.retry) order by l.t asc, l.created_at asc)
      from public.test_logs l where l.student_id = sid), '[]'::jsonb),
    'words', coalesce((
      select jsonb_object_agg(w.word_key, jsonb_build_object('w', w.word, 'm', w.meaning, 'wrong', w.wrong, 'right', w.correct, 'ok', w.ok))
      from public.student_words w where w.student_id = sid), '{}'::jsonb)
  );
end $$;

-- N-04: 구형 전체 로그 RPC 제거 (새 화면은 wordcard_teacher_student_log만 사용, index.html 참조 없음 확인)
drop function if exists public.wordcard_teacher_logs(text);

-- B-05: server-side code format/length/uniqueness validation on create/reissue
-- 코드는 4~40자, 공백 없음(이름+4자리 / 이름+부모+4자리 형식, 원하면 직접 입력)
create or replace function public.wordcard_teacher_create(p_teacher_code text, p_name text, p_student_code text, p_parent_code text)
returns uuid language plpgsql security definer set search_path = public as $$
declare
  nid uuid;
  nm text := trim(coalesce(p_name, ''));
  sc text := normalize(upper(trim(coalesce(p_student_code, ''))), NFC);
  pc text := normalize(upper(trim(coalesce(p_parent_code, ''))), NFC);
begin
  if not public._wc_teacher_ok(p_teacher_code) then
    perform set_config('response.status', '401', true);
    return null;
  end if;
  if nm = '' then raise exception 'NAME_REQUIRED'; end if;
  if length(nm) > 80 then raise exception 'NAME_TOO_LONG'; end if;
  if char_length(sc) < 4 or char_length(sc) > 40 or sc ~ '\s' then raise exception 'INVALID_STUDENT_CODE_FORMAT'; end if;
  if char_length(pc) < 4 or char_length(pc) > 40 or pc ~ '\s' then raise exception 'INVALID_PARENT_CODE_FORMAT'; end if;
  if sc = pc then raise exception 'CODE_DUPLICATE'; end if;
  if exists(select 1 from public.students s where s.student_code in (sc, pc) or s.parent_code in (sc, pc)) then
    raise exception 'CODE_DUPLICATE';
  end if;
  insert into public.students(name, student_code, parent_code)
  values (nm, sc, pc)
  returning id into nid;
  return nid;
end $$;

create or replace function public.wordcard_teacher_set_active(p_teacher_code text, p_id uuid, p_active boolean)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public._wc_teacher_ok(p_teacher_code) then
    perform set_config('response.status', '401', true);
    return;
  end if;
  update public.students set active = coalesce(p_active, false) where id = p_id;
end $$;

create or replace function public.wordcard_teacher_reissue(p_teacher_code text, p_id uuid, p_student_code text, p_parent_code text)
returns void language plpgsql security definer set search_path = public as $$
declare sc text := normalize(upper(trim(coalesce(p_student_code, ''))), NFC); pc text := normalize(upper(trim(coalesce(p_parent_code, ''))), NFC);
begin
  if not public._wc_teacher_ok(p_teacher_code) then
    perform set_config('response.status', '401', true);
    return;
  end if;
  if not exists(select 1 from public.students s where s.id = p_id) then raise exception 'STUDENT_NOT_FOUND'; end if;
  if char_length(sc) < 4 or char_length(sc) > 40 or sc ~ '\s' then raise exception 'INVALID_STUDENT_CODE_FORMAT'; end if;
  if char_length(pc) < 4 or char_length(pc) > 40 or pc ~ '\s' then raise exception 'INVALID_PARENT_CODE_FORMAT'; end if;
  if sc = pc then raise exception 'CODE_DUPLICATE'; end if;
  if exists(select 1 from public.students s where s.id <> p_id and (s.student_code in (sc, pc) or s.parent_code in (sc, pc))) then
    raise exception 'CODE_DUPLICATE';
  end if;
  update public.students set student_code = sc, parent_code = pc where id = p_id;
end $$;

create or replace function public.wordcard_teacher_delete(p_teacher_code text, p_id uuid)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public._wc_teacher_ok(p_teacher_code) then
    perform set_config('response.status', '401', true);
    return;
  end if;
  delete from public.students where id = p_id;
end $$;

create or replace function public.wordcard_set_teacher_code(p_old text, p_new text)
returns void language plpgsql security definer set search_path = public as $$
declare n text := upper(trim(coalesce(p_new, '')));
begin
  if not public._wc_teacher_ok(p_old) then
    perform set_config('response.status', '401', true);
    return;
  end if;
  if length(n) < 16 then raise exception 'CODE_TOO_SHORT'; end if;
  if length(n) > 64 or n !~ '^[A-Z0-9-]+$' then raise exception 'INVALID_TEACHER_CODE_FORMAT'; end if;
  if n = upper(trim(coalesce(p_old, ''))) then raise exception 'SAME_TEACHER_CODE'; end if;
  insert into public.app_settings(key, value) values ('teacher_code', n)
  on conflict (key) do update set value = excluded.value;
end $$;

-- 12레벨 단어장 뜻 검수 override: 공개 읽기(누구나) + 선생님 전용 저장/원복
drop function if exists public.wordcard_get_word_overrides();
create function public.wordcard_get_word_overrides()
returns jsonb language sql stable security definer set search_path = public as $$
  select coalesce(jsonb_object_agg(word_id::text, jsonb_build_object(
    'id', word_id,
    'word', word,
    'meaning', meaning,
    'alt', alt,
    'reviewed', reviewed,
    'updatedAt', (extract(epoch from updated_at) * 1000)::bigint
  )), '{}'::jsonb)
  from public.word_overrides;
$$;

drop function if exists public.wordcard_save_word_override(text, integer, text, jsonb, boolean, boolean);
create function public.wordcard_save_word_override(
  p_teacher_code text, p_word_id integer, p_meaning text default null, p_alt jsonb default null,
  p_reviewed boolean default false, p_delete boolean default false, p_word text default null
) returns void language plpgsql security definer set search_path = public as $$
declare
  v_m text := nullif(trim(coalesce(p_meaning, '')), '');
  v_alt jsonb := p_alt;
  v_word text := nullif(trim(coalesce(p_word, '')), '');
begin
  if not public._wc_teacher_ok(p_teacher_code) then
    perform set_config('response.status', '401', true);
    return;
  end if;
  if p_word_id is null or p_word_id < 1 or p_word_id > 100000 then raise exception 'INVALID_WORD_ID'; end if;
  if coalesce(p_delete, false) then
    delete from public.word_overrides where word_id = p_word_id;
    return;
  end if;
  if v_word is not null and char_length(v_word) > 120 then raise exception 'WORD_TOO_LONG'; end if;
  if v_m is not null and char_length(v_m) > 300 then raise exception 'MEANING_TOO_LONG'; end if;
  if v_alt is not null then
    if jsonb_typeof(v_alt) <> 'array' or jsonb_array_length(v_alt) > 8 then raise exception 'INVALID_ALT'; end if;
    if exists(
      select 1 from jsonb_array_elements(v_alt) e
       where jsonb_typeof(e) <> 'string' or length(e #>> '{}') > 200
    ) then raise exception 'INVALID_ALT'; end if;
    if jsonb_array_length(v_alt) = 0 then v_alt := null; end if;
  end if;
  insert into public.word_overrides(word_id, word, meaning, alt, reviewed, updated_at)
  values (p_word_id, v_word, v_m, v_alt, coalesce(p_reviewed, false), now())
  on conflict (word_id) do update
    set word = coalesce(excluded.word, public.word_overrides.word),
        meaning = excluded.meaning, alt = excluded.alt, reviewed = excluded.reviewed, updated_at = now();
end $$;

-- Function grants: only the wordcard_* API functions are callable by the browser role (anon).
revoke all on function public._wc_client_ip() from public, anon, authenticated;
revoke all on function public._wc_teacher_ok(text) from public, anon, authenticated;
revoke all on function public._wc_students_code_guard() from public, anon, authenticated;
revoke all on function public.wordcard_login(text) from public;
revoke all on function public.wordcard_get_log(text) from public;
revoke all on function public.wordcard_add_test(text, bigint, text, text, integer, integer, jsonb, boolean, text) from public;
revoke all on function public.wordcard_save_word(text, text, text, text, integer, integer, boolean) from public;
revoke all on function public.wordcard_clear_log(text, text) from public;
revoke all on function public.wordcard_teacher_list(text) from public;
revoke all on function public.wordcard_teacher_student_log(text, uuid) from public;
revoke all on function public.wordcard_teacher_create(text, text, text, text) from public;
revoke all on function public.wordcard_teacher_set_active(text, uuid, boolean) from public;
revoke all on function public.wordcard_teacher_reissue(text, uuid, text, text) from public;
revoke all on function public.wordcard_teacher_delete(text, uuid) from public;
revoke all on function public.wordcard_set_teacher_code(text, text) from public;
revoke all on function public.wordcard_get_word_overrides() from public;
revoke all on function public.wordcard_save_word_override(text, integer, text, jsonb, boolean, boolean, text) from public;

grant execute on function public.wordcard_login(text) to anon, authenticated;
grant execute on function public.wordcard_get_log(text) to anon, authenticated;
grant execute on function public.wordcard_add_test(text, bigint, text, text, integer, integer, jsonb, boolean, text) to anon, authenticated;
grant execute on function public.wordcard_save_word(text, text, text, text, integer, integer, boolean) to anon, authenticated;
grant execute on function public.wordcard_clear_log(text, text) to anon, authenticated;
grant execute on function public.wordcard_teacher_list(text) to anon, authenticated;
grant execute on function public.wordcard_teacher_student_log(text, uuid) to anon, authenticated;
grant execute on function public.wordcard_teacher_create(text, text, text, text) to anon, authenticated;
grant execute on function public.wordcard_teacher_set_active(text, uuid, boolean) to anon, authenticated;
grant execute on function public.wordcard_teacher_reissue(text, uuid, text, text) to anon, authenticated;
grant execute on function public.wordcard_teacher_delete(text, uuid) to anon, authenticated;
grant execute on function public.wordcard_set_teacher_code(text, text) to anon, authenticated;
grant execute on function public.wordcard_get_word_overrides() to anon, authenticated;
grant execute on function public.wordcard_save_word_override(text, integer, text, jsonb, boolean, boolean, text) to anon, authenticated;

notify pgrst, 'reload schema';
