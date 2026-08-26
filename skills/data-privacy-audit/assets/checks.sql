-- ============================================================================
-- Живые проверки доступа и хранения (PostgreSQL / Supabase)
-- ============================================================================
-- ТОЛЬКО ЧТЕНИЕ. Ни один запрос ничего не меняет.
-- Запускать под ролью с правом читать системные каталоги (обычно postgres).
-- Подставьте свои имена таблиц там, где стоит <...>.
-- ============================================================================

-- ── 1. Поля, похожие на персональные данные ─────────────────────────────────
select table_name, column_name, data_type
  from information_schema.columns
 where table_schema = 'public'
   and column_name ~* '(phone|tel|email|mail|fio|passport|birth|snils|inn|addr|photo|avatar|geo|ip_addr|token|raw_)'
 order by table_name, column_name;

-- ── 2. Места, где оседают сырые данные целиком ──────────────────────────────
select table_name, column_name
  from information_schema.columns
 where table_schema = 'public'
   and data_type in ('jsonb','json','text','bytea')
   and column_name ~* '(raw|payload|body|response|request|mime|content|attachment|dump)'
 order by table_name;

-- ── 3. Что доступно анонимной роли ──────────────────────────────────────────
-- В Supabase гранты на таблицы выданы широко по умолчанию, и таблицы защищает
-- построчная политика. Поэтому смотреть надо не только гранты, но и включена ли
-- политика: таблица с грантом и БЕЗ включённого RLS открыта всем.
select c.relname as объект,
       c.relrowsecurity as политика_включена,
       (select count(*) from pg_policies p where p.tablename = c.relname) as политик
  from pg_class c join pg_namespace n on n.oid = c.relnamespace
 where n.nspname = 'public' and c.relkind = 'r'
   and not c.relrowsecurity
 order by 1;

-- ── 4. Витрины, выполняющиеся с правами создателя ───────────────────────────
-- Такая витрина обходит политики исходных таблиц.
select c.relname as витрина,
       coalesce((select option_value from pg_options_to_table(c.reloptions)
                  where option_name = 'security_invoker'), 'нет') as с_правами_вызывающего,
       (select string_agg(distinct g.grantee, ', ')
          from information_schema.role_table_grants g
         where g.table_name = c.relname
           and g.grantee in ('anon','authenticated','PUBLIC')) as выдано_ролям
  from pg_class c join pg_namespace n on n.oid = c.relnamespace
 where n.nspname = 'public' and c.relkind in ('v','m')
 order by 1;

-- ── 5. Функции с правами владельца, доступные пользовательским ролям ────────
select p.proname as функция,
       string_agg(distinct r.rolname, ', ') as роли
  from pg_proc p
  join pg_namespace n on n.oid = p.pronamespace,
       lateral aclexplode(p.proacl) a
  join pg_roles r on r.oid = a.grantee
 where n.nspname = 'public'
   and p.prosecdef                                   -- выполняется с правами владельца
   and r.rolname in ('anon','authenticated','PUBLIC')
 group by 1
 order by 1;

-- ── 6. Проверяют ли политики разрешения пользователя ────────────────────────
-- Подставьте префикс своих флагов доступа (например 'can_', 'perm_', 'role').
select tablename, policyname, cmd,
       (coalesce(qual,'') || coalesce(with_check,'')) ~* '(can_|perm_|role)' as учитывает_разрешения
  from pg_policies
 where schemaname = 'public'
 order by учитывает_разрешения, tablename, cmd;

-- ── 7. Права на конкретный объект ───────────────────────────────────────────
select grantee, privilege_type
  from information_schema.role_table_grants
 where table_name = '<объект>'
 order by grantee, privilege_type;

-- ── 8. Фоновые задачи: что стоит и чем закончилось ──────────────────────────
-- Требует pg_cron. Для других планировщиков — смотрите их журнал так же.
select jobid, jobname, schedule, active, left(command, 160) as команда
  from cron.job order by jobid;

select j.jobname, d.status, left(d.return_message, 160) as сообщение, d.end_time
  from cron.job_run_details d
  join cron.job j on j.jobid = d.jobid
 order by d.end_time desc
 limit 30;

-- Только упавшие за последнюю неделю — сюда и надо смотреть в первую очередь.
select j.jobname, count(*) as падений, max(d.end_time) as последнее
  from cron.job_run_details d
  join cron.job j on j.jobid = d.jobid
 where d.status <> 'succeeded' and d.end_time > now() - interval '7 days'
 group by 1 order by 2 desc;

-- ── 9. Сколько просроченных данных лежит прямо сейчас ───────────────────────
select count(*) as всего,
       count(*) filter (where <колонка с датой> < now() - interval '<срок>') as просрочено
  from public.<таблица>;

-- ── 10. Общие сведения об инсталляции ───────────────────────────────────────
select current_setting('server_version') as версия_postgres,
       current_setting('TimeZone') as часовой_пояс,
       pg_size_pretty(pg_database_size(current_database())) as размер_базы;
