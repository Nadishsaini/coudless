create table public.flares (
  id uuid primary key default gen_random_uuid(),
  sender_id uuid not null references auth.users(id) on delete cascade,
  mode text not null check (mode in ('open', 'sos')),
  status text not null default 'active'
    check (status in ('active', 'matched', 'expired')),
  recipient_id uuid references auth.users(id) on delete cascade,
  prompt text,
  sender_revealed boolean not null default false,
  recipient_revealed boolean not null default false,
  expires_at timestamptz not null,
  created_at timestamptz not null default now(),
  constraint flares_mode_prompt_length check (
    prompt is null or char_length(prompt) <= case mode when 'open' then 40 else 60 end
  ),
  constraint flares_mode_recipient check (
    (mode = 'open' and (
      (status = 'active' and recipient_id is null)
      or (status in ('matched', 'expired') and recipient_id is not null)
      or (status = 'expired' and recipient_id is null)
    ))
    or (mode = 'sos' and recipient_id is not null and status in ('active', 'expired'))
  )
);

create index flares_open_active_idx
  on public.flares (created_at desc)
  where mode = 'open' and status = 'active' and recipient_id is null;
create index flares_sender_cooldown_idx on public.flares (sender_id, mode, created_at desc);
create index flares_recipient_active_idx on public.flares (recipient_id, mode, status, expires_at);

create table public.flare_active_devices (
  user_id uuid not null references auth.users(id) on delete cascade,
  session_id uuid not null,
  device_id text not null references public.device_profiles(device_id) on delete cascade,
  primary key (user_id, session_id)
);

create table public.flare_members (
  flare_id uuid not null references public.flares(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  device_id text not null references public.device_profiles(device_id) on delete cascade,
  primary key (flare_id, user_id),
  unique (flare_id, device_id)
);

create table public.flare_trusted_contacts (
  owner_id uuid not null references auth.users(id) on delete cascade,
  contact_device_id text not null references public.device_profiles(device_id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (owner_id, contact_device_id)
);

create table public.flare_messages (
  id uuid primary key default gen_random_uuid(),
  flare_id uuid not null references public.flares(id) on delete cascade,
  sender_id uuid not null references auth.users(id) on delete cascade,
  body text not null check (char_length(body) between 1 and 250000),
  created_at timestamptz not null default now()
);

create index flare_messages_room_created_idx on public.flare_messages (flare_id, created_at);

alter table public.flares enable row level security;
alter table public.flare_active_devices enable row level security;
alter table public.flare_members enable row level security;
alter table public.flare_trusted_contacts enable row level security;
alter table public.flare_messages enable row level security;

grant select on public.flares to authenticated;
grant select on public.flare_members to authenticated;
grant select, insert on public.flare_messages to authenticated;

create policy "Users read pending open flares and their own flares"
on public.flares for select to authenticated
using (
  (mode = 'open' and status = 'active' and recipient_id is null and expires_at > now())
  or sender_id = (select auth.uid())
  or recipient_id = (select auth.uid())
);

create policy "Users read only their own flare member identity"
on public.flare_members for select to authenticated
using (user_id = (select auth.uid()));

create policy "Users read messages in their active matched flare"
on public.flare_messages for select to authenticated
using (
  exists (
    select 1
    from public.flares f
    join public.flare_members m on m.flare_id = f.id
    where f.id = flare_messages.flare_id
      and f.mode = 'open'
      and f.status = 'matched'
      and f.expires_at > now()
      and m.user_id = (select auth.uid())
  )
);

create policy "Users send encrypted messages in their active matched flare"
on public.flare_messages for insert to authenticated
with check (
  sender_id = (select auth.uid())
  and exists (
    select 1
    from public.flares f
    join public.flare_members m on m.flare_id = f.id
    where f.id = flare_messages.flare_id
      and f.mode = 'open'
      and f.status = 'matched'
      and f.expires_at > now()
      and m.user_id = (select auth.uid())
  )
);

create policy "Users manage their active flare device"
on public.flare_active_devices for all to authenticated
using (user_id = (select auth.uid()))
with check (user_id = (select auth.uid()));

create policy "Users manage their trusted flare contacts"
on public.flare_trusted_contacts for all to authenticated
using (owner_id = (select auth.uid()))
with check (owner_id = (select auth.uid()));

create or replace function public.set_flare_active_device(device_id text)
returns void
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_session_id uuid := (auth.jwt() ->> 'session_id')::uuid;
begin
  if auth.uid() is null or v_session_id is null or not exists (
    select 1 from public.device_profiles dp
    where dp.user_id = auth.uid() and dp.device_id = set_flare_active_device.device_id
  ) then
    raise exception 'This Cloudless ID is not registered to your account.';
  end if;
  insert into public.flare_active_devices (user_id, session_id, device_id)
  values (auth.uid(), v_session_id, set_flare_active_device.device_id)
  on conflict (user_id, session_id) do update set device_id = excluded.device_id;
end;
$$;

create or replace function public.register_flare_contact(contact_device_id text)
returns void
language plpgsql
security definer
set search_path = public, pg_temp
as $$
begin
  if auth.uid() is null or not exists (
    select 1
    from public.device_profiles dp
    where dp.device_id = register_flare_contact.contact_device_id
      and dp.user_id <> auth.uid()
  ) then
    raise exception 'That Cloudless ID is not available as a contact.';
  end if;
  insert into public.flare_trusted_contacts (owner_id, contact_device_id)
  values (auth.uid(), register_flare_contact.contact_device_id)
  on conflict do nothing;
end;
$$;

create or replace function public.create_open_flare(prompt text default null)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_user_id uuid := auth.uid();
  v_session_id uuid := (auth.jwt() ->> 'session_id')::uuid;
  v_device_id text;
  v_flare public.flares;
begin
  if v_user_id is null or v_session_id is null then raise exception 'Sign in before firing a flare.'; end if;
  if prompt is not null and char_length(prompt) > 40 then
    raise exception 'Open Frequency tags are limited to 40 characters.';
  end if;
  perform pg_advisory_xact_lock(hashtextextended(v_user_id::text || ':open-flare', 0));
  select d.device_id into v_device_id
  from public.flare_active_devices d where d.user_id = v_user_id and d.session_id = v_session_id;
  if v_device_id is null then raise exception 'Select a Cloudless ID before firing a flare.'; end if;
  if (
    select count(*) from public.flares f
    where f.sender_id = v_user_id and f.mode = 'open'
      and f.created_at >= now() - interval '24 hours'
  ) >= 3 then
    raise exception 'Open Frequency is limited to 3 flares per 24 hours.';
  end if;
  insert into public.flares (sender_id, mode, prompt, expires_at)
  values (v_user_id, 'open', nullif(btrim(prompt), ''), now() + interval '20 minutes')
  returning * into v_flare;
  insert into public.flare_members (flare_id, user_id, device_id)
  values (v_flare.id, v_user_id, v_device_id);
  return to_jsonb(v_flare);
end;
$$;

create or replace function public.create_sos_flare(recipient_device_id text, prompt text default null)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_user_id uuid := auth.uid();
  v_session_id uuid := (auth.jwt() ->> 'session_id')::uuid;
  v_sender_device_id text;
  v_recipient_id uuid;
  v_flare public.flares;
begin
  if v_user_id is null or v_session_id is null then raise exception 'Sign in before sending an SOS.'; end if;
  if prompt is not null and char_length(prompt) > 60 then
    raise exception 'SOS notes are limited to 60 characters.';
  end if;
  perform pg_advisory_xact_lock(hashtextextended(v_user_id::text || ':sos-flare', 0));
  select d.device_id into v_sender_device_id
  from public.flare_active_devices d where d.user_id = v_user_id and d.session_id = v_session_id;
  if v_sender_device_id is null then raise exception 'Select a Cloudless ID before sending an SOS.'; end if;
  if not exists (
    select 1 from public.flare_trusted_contacts c
    where c.owner_id = v_user_id and c.contact_device_id = recipient_device_id
  ) then
    raise exception 'SOS can only be sent to a saved contact.';
  end if;
  select dp.user_id into v_recipient_id
  from public.device_profiles dp where dp.device_id = recipient_device_id;
  if v_recipient_id is null or v_recipient_id = v_user_id then
    raise exception 'Choose a different registered Cloudless contact.';
  end if;
  if (
    select count(*) from public.flares f
    where f.sender_id = v_user_id and f.mode = 'sos'
      and f.created_at >= now() - interval '24 hours'
  ) >= 1 then
    raise exception 'SOS Flare is limited to 1 flare per 24 hours.';
  end if;
  insert into public.flares (sender_id, mode, recipient_id, prompt, expires_at)
  values (v_user_id, 'sos', v_recipient_id, nullif(btrim(prompt), ''), now() + interval '15 minutes')
  returning * into v_flare;
  insert into public.flare_members (flare_id, user_id, device_id)
  values (v_flare.id, v_user_id, v_sender_device_id),
         (v_flare.id, v_recipient_id, recipient_device_id);
  return to_jsonb(v_flare);
end;
$$;

create or replace function public.catch_open_flare(flare_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_user_id uuid := auth.uid();
  v_session_id uuid := (auth.jwt() ->> 'session_id')::uuid;
  v_device_id text;
  v_flare public.flares;
begin
  if v_user_id is null or v_session_id is null then raise exception 'Sign in before catching a flare.'; end if;
  select d.device_id into v_device_id
  from public.flare_active_devices d where d.user_id = v_user_id and d.session_id = v_session_id;
  if v_device_id is null then raise exception 'Select a Cloudless ID before catching a flare.'; end if;
  select f.* into v_flare
  from public.flares f
  where f.id = catch_open_flare.flare_id
  for update skip locked;
  if not found
    or v_flare.mode <> 'open'
    or v_flare.status <> 'active'
    or v_flare.recipient_id is not null
    or v_flare.sender_id = v_user_id
    or v_flare.expires_at <= now() then
    raise exception 'This flare is no longer available.';
  end if;
  update public.flares f
  set recipient_id = v_user_id,
      status = 'matched',
      expires_at = now() + interval '20 minutes'
  where f.id = v_flare.id
  returning * into v_flare;
  insert into public.flare_members (flare_id, user_id, device_id)
  values (v_flare.id, v_user_id, v_device_id);
  return to_jsonb(v_flare);
end;
$$;

create or replace function public.reveal_flare_identity(flare_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_flare public.flares;
begin
  update public.flares f
  set sender_revealed = sender_revealed or sender_id = auth.uid(),
      recipient_revealed = recipient_revealed or recipient_id = auth.uid()
  where f.id = reveal_flare_identity.flare_id
    and f.mode = 'open'
    and f.status = 'matched'
    and f.expires_at > now()
    and (f.sender_id = auth.uid() or f.recipient_id = auth.uid())
  returning * into v_flare;
  if not found then raise exception 'This temporary chat has expired.'; end if;
  return jsonb_build_object(
    'sender_revealed', v_flare.sender_revealed,
    'recipient_revealed', v_flare.recipient_revealed
  );
end;
$$;

create or replace function public.get_flare_peer_device(flare_id uuid)
returns text
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_flare public.flares;
  v_device_id text;
begin
  select f.* into v_flare
  from public.flares f
  join public.flare_members own on own.flare_id = f.id and own.user_id = auth.uid()
  where f.id = get_flare_peer_device.flare_id
    and f.expires_at > now()
    and (
      f.mode = 'sos'
      or (f.mode = 'open' and f.status = 'matched'
        and f.sender_revealed and f.recipient_revealed)
    );
  if not found then raise exception 'The other Cloudless ID is not revealed yet.'; end if;
  select peer.device_id into v_device_id
  from public.flare_members peer
  where peer.flare_id = v_flare.id and peer.user_id <> auth.uid();
  return v_device_id;
end;
$$;

create or replace function public.get_flare_peer_key(flare_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_device_id text;
  v_public_key jsonb;
begin
  if not exists (
    select 1 from public.flares f
    join public.flare_members own on own.flare_id = f.id and own.user_id = auth.uid()
    where f.id = get_flare_peer_key.flare_id
      and f.mode = 'open' and f.status = 'matched' and f.expires_at > now()
  ) then
    raise exception 'This temporary chat is no longer active.';
  end if;
  select peer.device_id into v_device_id
  from public.flare_members peer
  where peer.flare_id = get_flare_peer_key.flare_id and peer.user_id <> auth.uid();
  select k.public_key into v_public_key
  from public.device_public_keys k where k.device_id = v_device_id;
  if v_public_key is null then raise exception 'The other Cloudless ID has no encryption key.'; end if;
  return v_public_key;
end;
$$;

create or replace function public.expire_flare(flare_id uuid)
returns boolean
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_expired_id uuid;
begin
  update public.flares f
  set status = 'expired'
  where f.id = expire_flare.flare_id
    and f.expires_at <= now()
    and f.status <> 'expired'
    and (
      f.sender_id = auth.uid()
      or f.recipient_id = auth.uid()
      or (f.mode = 'open' and f.recipient_id is null)
    );
  if not found then return false; end if;
  delete from public.flare_messages m where m.flare_id = expire_flare.flare_id;
  delete from public.flare_members m where m.flare_id = expire_flare.flare_id;
  return true;
end;
$$;

create or replace function public.expire_stale_flares()
returns integer
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_expired_ids uuid[];
begin
  with expired as (
    update public.flares f
    set status = 'expired'
    where f.status <> 'expired' and f.expires_at <= now()
    returning f.id
  )
  select array_agg(expired.id) into v_expired_ids from expired;
  if v_expired_ids is null then return 0; end if;
  delete from public.flare_messages m where m.flare_id = any(v_expired_ids);
  delete from public.flare_members m where m.flare_id = any(v_expired_ids);
  return cardinality(v_expired_ids);
end;
$$;

revoke all on function public.set_flare_active_device(text) from public;
revoke all on function public.register_flare_contact(text) from public;
revoke all on function public.create_open_flare(text) from public;
revoke all on function public.create_sos_flare(text, text) from public;
revoke all on function public.catch_open_flare(uuid) from public;
revoke all on function public.reveal_flare_identity(uuid) from public;
revoke all on function public.get_flare_peer_device(uuid) from public;
revoke all on function public.get_flare_peer_key(uuid) from public;
revoke all on function public.expire_flare(uuid) from public;
revoke all on function public.expire_stale_flares() from public;

grant execute on function public.set_flare_active_device(text) to authenticated;
grant execute on function public.register_flare_contact(text) to authenticated;
grant execute on function public.create_open_flare(text) to authenticated;
grant execute on function public.create_sos_flare(text, text) to authenticated;
grant execute on function public.catch_open_flare(uuid) to authenticated;
grant execute on function public.reveal_flare_identity(uuid) to authenticated;
grant execute on function public.get_flare_peer_device(uuid) to authenticated;
grant execute on function public.get_flare_peer_key(uuid) to authenticated;
grant execute on function public.expire_flare(uuid) to authenticated;
grant execute on function public.expire_stale_flares() to authenticated;

do $$
begin
  if not exists (
    select 1 from pg_publication_tables
    where pubname = 'supabase_realtime'
      and schemaname = 'public'
      and tablename = 'flares'
  ) then
    alter publication supabase_realtime add table public.flares;
  end if;
  if not exists (
    select 1 from pg_publication_tables
    where pubname = 'supabase_realtime'
      and schemaname = 'public'
      and tablename = 'flare_messages'
  ) then
    alter publication supabase_realtime add table public.flare_messages;
  end if;
end
$$;
