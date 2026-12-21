-- 단어카드 연습장 (wordcard-practice) Supabase schema
-- Tables + RPC functions; direct table access from anon is closed by RLS + revoke.
create extension if not exists pgcrypto;

create table if not exists public.app_settings (
  key text primary key,
  value text not null
);
insert into public.app_settings(key, value) values ('teacher_code', 'TEACHER-2026')
on conflict (key) do nothing;

create table if not exists public.students (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  student_code text unique not null,
  parent_code text unique not null,
  active boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists public.test_logs (
  id uuid primary key default gen_random_uuid(),
  student_id uuid not null references public.students(id) on delete cascade,
  student_code text not null,
  t bigint not null,
  src text not null default '',
  type text not null,
  n integer not null default 0,
  correct integer not null default 0,
  wrong jsonb not null default '[]'::jsonb,
  retry boolean not null default false,
  created_at timestamptz not null default now()
);
create index if not exists test_logs_student_idx on public.test_logs(student_id, t);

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

alter table public.app_settings enable row level security;
alter table public.students enable row level security;
alter table public.test_logs enable row level security;
alter table public.student_words enable row level security;

revoke all on public.app_settings, public.students, public.test_logs, public.student_words from anon, authenticated;
grant all on public.app_settings, public.students, public.test_logs, public.student_words to service_role;

create or replace function public._wc_teacher_ok(p_code text)
returns boolean language sql stable security definer set search_path = public as $$
  select exists(
    select 1 from public.app_settings
    where key = 'teacher_code' and value = upper(trim(coalesce(p_code, '')))
  );
$$;

create or replace function public.wordcard_login(p_code text)
returns table(id uuid, name text, role text, active boolean)
language plpgsql stable security definer set search_path = public as $$
declare c text := upper(trim(coalesce(p_code, '')));
begin
  if c = '' then return; end if;
  if exists(select 1 from public.app_settings where key='teacher_code' and value=c) then
    return query select null::uuid, '선생님'::text, 'teacher'::text, true;
    return;
  end if;
  return query
    select s.id, s.name, 'student'::text, s.active from public.students s where s.student_code = c;
  if not found then
    return query
      select s.id, s.name, 'parent'::text, s.active from public.students s where s.parent_code = c;
  end if;
end $$;

create or replace function public.wordcard_get_log(p_code text)
returns jsonb language plpgsql stable security definer set search_path = public as $$
declare c text := upper(trim(coalesce(p_code, ''))); sid uuid;
begin
  select s.id into sid from public.students s
   where s.student_code = c or s.parent_code = c
   order by (s.student_code = c) desc limit 1;
  if sid is null then return null; end if;
  return jsonb_build_object(
    'tests', coalesce((
      select jsonb_agg(jsonb_build_object('id', l.id, 't', l.t, 'src', l.src, 'type', l.type, 'n', l.n, 'right', l.correct, 'wrong', l.wrong, 'retry', l.retry) order by l.t asc, l.created_at asc)
      from public.test_logs l where l.student_id = sid), '[]'::jsonb),
    'words', coalesce((
      select jsonb_object_agg(w.word_key, jsonb_build_object('w', w.word, 'm', w.meaning, 'wrong', w.wrong, 'right', w.correct, 'ok', w.ok))
      from public.student_words w where w.student_id = sid), '{}'::jsonb)
  );
end $$;

create or replace function public.wordcard_add_test(
  p_code text, p_t bigint, p_src text, p_type text, p_n integer, p_right integer, p_wrong jsonb, p_retry boolean
) returns uuid language plpgsql security definer set search_path = public as $$
declare c text := upper(trim(coalesce(p_code, ''))); sid uuid; sc text; lid uuid;
begin
  select s.id, s.student_code into sid, sc from public.students s
   where s.student_code = c and s.active = true;
  if sid is null then raise exception 'INVALID_OR_INACTIVE_CODE'; end if;
  insert into public.test_logs(student_id, student_code, t, src, type, n, correct, wrong, retry)
  values (sid, sc, coalesce(p_t, (extract(epoch from now())*1000)::bigint), coalesce(p_src, ''), coalesce(p_type, ''),
          coalesce(p_n, 0), coalesce(p_right, 0), coalesce(p_wrong, '[]'::jsonb), coalesce(p_retry, false))
  returning id into lid;
  delete from public.test_logs where student_id = sid and id not in (
    select id from public.test_logs where student_id = sid order by t desc, created_at desc limit 200
  );
  return lid;
end $$;

create or replace function public.wordcard_save_word(
  p_code text, p_key text, p_word text, p_meaning text, p_wrong integer, p_right integer, p_ok boolean
) returns void language plpgsql security definer set search_path = public as $$
declare sid uuid;
begin
  select s.id into sid from public.students s where s.student_code = upper(trim(coalesce(p_code, ''))) and s.active = true;
  if sid is null then raise exception 'INVALID_OR_INACTIVE_CODE'; end if;
  insert into public.student_words(student_id, word_key, word, meaning, wrong, correct, ok, updated_at)
  values (sid, p_key, p_word, coalesce(p_meaning, ''), coalesce(p_wrong, 0), coalesce(p_right, 0), coalesce(p_ok, true), now())
  on conflict (student_id, word_key) do update
    set word = excluded.word, meaning = excluded.meaning, wrong = excluded.wrong,
        correct = excluded.correct, ok = excluded.ok, updated_at = now();
end $$;

create or replace function public.wordcard_clear_log(p_code text)
returns void language plpgsql security definer set search_path = public as $$
declare sid uuid;
begin
  select s.id into sid from public.students s where s.student_code = upper(trim(coalesce(p_code, ''))) and s.active = true;
  if sid is null then raise exception 'INVALID_OR_INACTIVE_CODE'; end if;
  delete from public.test_logs where student_id = sid;
  delete from public.student_words where student_id = sid;
end $$;

create or replace function public.wordcard_teacher_list(p_teacher_code text)
returns table(id uuid, name text, student_code text, parent_code text, active boolean, created_at timestamptz)
language plpgsql stable security definer set search_path = public as $$
begin
  if not public._wc_teacher_ok(p_teacher_code) then raise exception 'INVALID_TEACHER_CODE'; end if;
  return query select s.id, s.name, s.student_code, s.parent_code, s.active, s.created_at from public.students s order by s.created_at asc;
end $$;

create or replace function public.wordcard_teacher_logs(p_teacher_code text)
returns jsonb language plpgsql stable security definer set search_path = public as $$
declare res jsonb := '{}'::jsonb; r record;
begin
  if not public._wc_teacher_ok(p_teacher_code) then raise exception 'INVALID_TEACHER_CODE'; end if;
  for r in select s.id as sid from public.students s loop
    res := res || jsonb_build_object(r.sid::text, jsonb_build_object(
      'tests', coalesce((
        select jsonb_agg(jsonb_build_object('id', l.id, 't', l.t, 'src', l.src, 'type', l.type, 'n', l.n, 'right', l.correct, 'wrong', l.wrong, 'retry', l.retry) order by l.t asc, l.created_at asc)
        from public.test_logs l where l.student_id = r.sid), '[]'::jsonb),
      'words', coalesce((
        select jsonb_object_agg(w.word_key, jsonb_build_object('w', w.word, 'm', w.meaning, 'wrong', w.wrong, 'right', w.correct, 'ok', w.ok))
        from public.student_words w where w.student_id = r.sid), '{}'::jsonb)
    ));
  end loop;
  return res;
end $$;

create or replace function public.wordcard_teacher_create(p_teacher_code text, p_name text, p_student_code text, p_parent_code text)
returns uuid language plpgsql security definer set search_path = public as $$
declare nid uuid;
begin
  if not public._wc_teacher_ok(p_teacher_code) then raise exception 'INVALID_TEACHER_CODE'; end if;
  if coalesce(trim(p_name), '') = '' then raise exception 'NAME_REQUIRED'; end if;
  insert into public.students(name, student_code, parent_code)
  values (trim(p_name), upper(trim(p_student_code)), upper(trim(p_parent_code)))
  returning id into nid;
  return nid;
end $$;

create or replace function public.wordcard_teacher_set_active(p_teacher_code text, p_id uuid, p_active boolean)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public._wc_teacher_ok(p_teacher_code) then raise exception 'INVALID_TEACHER_CODE'; end if;
  update public.students set active = p_active where id = p_id;
end $$;

create or replace function public.wordcard_teacher_reissue(p_teacher_code text, p_id uuid, p_student_code text, p_parent_code text)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public._wc_teacher_ok(p_teacher_code) then raise exception 'INVALID_TEACHER_CODE'; end if;
  update public.students set student_code = upper(trim(p_student_code)), parent_code = upper(trim(p_parent_code)) where id = p_id;
end $$;

create or replace function public.wordcard_teacher_delete(p_teacher_code text, p_id uuid)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public._wc_teacher_ok(p_teacher_code) then raise exception 'INVALID_TEACHER_CODE'; end if;
  delete from public.students where id = p_id;
end $$;

create or replace function public.wordcard_set_teacher_code(p_old text, p_new text)
returns void language plpgsql security definer set search_path = public as $$
declare n text := upper(trim(coalesce(p_new, '')));
begin
  if not public._wc_teacher_ok(p_old) then raise exception 'INVALID_TEACHER_CODE'; end if;
  if length(n) < 6 then raise exception 'CODE_TOO_SHORT'; end if;
  update public.app_settings set value = n where key = 'teacher_code';
end $$;

-- Function grants: only the wordcard_* API functions are callable by the browser role (anon).
revoke all on function public._wc_teacher_ok(text) from public, anon, authenticated;
revoke all on function public.wordcard_login(text) from public;
revoke all on function public.wordcard_get_log(text) from public;
revoke all on function public.wordcard_add_test(text, bigint, text, text, integer, integer, jsonb, boolean) from public;
revoke all on function public.wordcard_save_word(text, text, text, text, integer, integer, boolean) from public;
revoke all on function public.wordcard_clear_log(text) from public;
revoke all on function public.wordcard_teacher_list(text) from public;
revoke all on function public.wordcard_teacher_logs(text) from public;
revoke all on function public.wordcard_teacher_create(text, text, text, text) from public;
revoke all on function public.wordcard_teacher_set_active(text, uuid, boolean) from public;
revoke all on function public.wordcard_teacher_reissue(text, uuid, text, text) from public;
revoke all on function public.wordcard_teacher_delete(text, uuid) from public;
revoke all on function public.wordcard_set_teacher_code(text, text) from public;

grant execute on function public.wordcard_login(text) to anon, authenticated;
grant execute on function public.wordcard_get_log(text) to anon, authenticated;
grant execute on function public.wordcard_add_test(text, bigint, text, text, integer, integer, jsonb, boolean) to anon, authenticated;
grant execute on function public.wordcard_save_word(text, text, text, text, integer, integer, boolean) to anon, authenticated;
grant execute on function public.wordcard_clear_log(text) to anon, authenticated;
grant execute on function public.wordcard_teacher_list(text) to anon, authenticated;
grant execute on function public.wordcard_teacher_logs(text) to anon, authenticated;
grant execute on function public.wordcard_teacher_create(text, text, text, text) to anon, authenticated;
grant execute on function public.wordcard_teacher_set_active(text, uuid, boolean) to anon, authenticated;
grant execute on function public.wordcard_teacher_reissue(text, uuid, text, text) to anon, authenticated;
grant execute on function public.wordcard_teacher_delete(text, uuid) to anon, authenticated;
grant execute on function public.wordcard_set_teacher_code(text, text) to anon, authenticated;

notify pgrst, 'reload schema';
