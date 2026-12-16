alter table public.device_public_keys
  add column if not exists public_bio text not null default '',
  add column if not exists avatar_data text;

do $$
begin
  if not exists (
    select 1
    from pg_constraint
    where conname = 'device_public_keys_public_bio_length'
      and conrelid = 'public.device_public_keys'::regclass
  ) then
    alter table public.device_public_keys
      add constraint device_public_keys_public_bio_length
      check (char_length(public_bio) <= 190);
  end if;

  if not exists (
    select 1
    from pg_constraint
    where conname = 'device_public_keys_avatar_data_format'
      and conrelid = 'public.device_public_keys'::regclass
  ) then
    alter table public.device_public_keys
      add constraint device_public_keys_avatar_data_format
      check (
        avatar_data is null
        or (
          char_length(avatar_data) <= 150000
          and avatar_data ~ '^data:image/jpeg;base64,[A-Za-z0-9+/]+={0,2}$'
        )
      );
  end if;

  if not exists (
    select 1
    from pg_publication_tables
    where pubname = 'supabase_realtime'
      and schemaname = 'public'
      and tablename = 'device_public_keys'
  ) then
    alter publication supabase_realtime add table public.device_public_keys;
  end if;
end
$$;
