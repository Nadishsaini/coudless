create table public.device_profiles (
  user_id uuid primary key references auth.users (id) on delete cascade,
  device_id text not null unique
    check (device_id ~* '^CLD-[A-Z0-9-]{4,80}$')
);

alter table public.device_profiles enable row level security;

grant select, insert, update on public.device_profiles to authenticated;

create policy "Users can manage their own device profile"
on public.device_profiles
for all
to authenticated
using (user_id = (select auth.uid()))
with check (user_id = (select auth.uid()));

create policy "Users can receive broadcasts for their device"
on realtime.messages
for select
to authenticated
using (
  exists (
    select 1
    from public.device_profiles
    where user_id = (select auth.uid())
      and realtime.topic() = 'device:' || device_id
  )
);
