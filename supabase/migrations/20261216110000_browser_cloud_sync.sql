alter table public.device_profiles
  drop constraint if exists device_profiles_pkey;

alter table public.device_profiles
  add constraint device_profiles_pkey primary key (user_id, device_id);

create table public.cloud_vaults (
  user_id uuid not null references auth.users (id) on delete cascade,
  device_id text not null unique
    check (device_id ~* '^CLD-[A-Z0-9-]{4,80}$'),
  label text not null check (char_length(label) between 1 and 60),
  salt text not null,
  iv text not null,
  ciphertext text not null,
  revision bigint not null default 1 check (revision > 0),
  updated_at timestamptz not null default now(),
  primary key (user_id, device_id)
);

alter table public.cloud_vaults enable row level security;
grant select, insert, update, delete on public.cloud_vaults to authenticated;

create policy "Users manage their encrypted cloud vaults"
on public.cloud_vaults
for all
to authenticated
using (user_id = (select auth.uid()))
with check (user_id = (select auth.uid()));

create table public.device_public_keys (
  device_id text primary key
    check (device_id ~* '^CLD-[A-Z0-9-]{4,80}$'),
  public_key jsonb not null,
  public_name text not null check (char_length(public_name) between 1 and 60),
  updated_at timestamptz not null default now()
);

alter table public.device_public_keys enable row level security;
grant select, insert, update, delete on public.device_public_keys to authenticated;

create policy "Authenticated users can look up public device keys"
on public.device_public_keys
for select
to authenticated
using (true);

create policy "Users manage public keys for their own devices"
on public.device_public_keys
for all
to authenticated
using (
  exists (
    select 1 from public.device_profiles
    where user_id = (select auth.uid())
      and device_id = device_public_keys.device_id
  )
)
with check (
  exists (
    select 1 from public.device_profiles
    where user_id = (select auth.uid())
      and device_id = device_public_keys.device_id
  )
);

alter table public.message_queue
  drop constraint if exists message_queue_body_check;

alter table public.message_queue
  add constraint message_queue_body_check
  check (char_length(body) between 1 and 70000);

create index if not exists message_queue_recipient_created_idx
  on public.message_queue (recipient_id, created_at);

do $$
begin
  if not exists (
    select 1 from pg_publication_tables
    where pubname = 'supabase_realtime'
      and schemaname = 'public'
      and tablename = 'cloud_vaults'
  ) then
    alter publication supabase_realtime add table public.cloud_vaults;
  end if;
end
$$;
