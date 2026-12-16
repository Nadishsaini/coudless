create table public.message_queue (
  id text primary key,
  sender_id text not null check (sender_id ~* '^CLD-[A-Z0-9-]{4,80}$'),
  recipient_id text not null check (recipient_id ~* '^CLD-[A-Z0-9-]{4,80}$'),
  message_timestamp timestamptz not null,
  body text not null check (char_length(body) between 1 and 10000),
  created_at timestamptz not null default now()
);

alter table public.message_queue enable row level security;
grant select, insert, delete on public.message_queue to authenticated;

create policy "Authenticated devices can queue their own messages"
on public.message_queue
for insert
to authenticated
with check (
  exists (
    select 1 from public.device_profiles
    where user_id = (select auth.uid())
      and device_id = sender_id
  )
);

create policy "Devices can read their queued messages"
on public.message_queue
for select
to authenticated
using (
  exists (
    select 1 from public.device_profiles
    where user_id = (select auth.uid())
      and device_id = recipient_id
  )
);

create policy "Devices can acknowledge their queued messages"
on public.message_queue
for delete
to authenticated
using (
  exists (
    select 1 from public.device_profiles
    where user_id = (select auth.uid())
      and device_id = recipient_id
  )
);
