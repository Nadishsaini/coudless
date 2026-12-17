drop policy if exists "Authenticated users can view Cloudless presence"
  on realtime.messages;

create policy "Authenticated users can view Cloudless presence"
on realtime.messages
for select
to authenticated
using (
  realtime.topic() = 'cloudless-global-presence-v1'
  and realtime.messages.extension = 'presence'
);

drop policy if exists "Authenticated users can publish Cloudless presence"
  on realtime.messages;

create policy "Authenticated users can publish Cloudless presence"
on realtime.messages
for insert
to authenticated
with check (
  realtime.topic() = 'cloudless-global-presence-v1'
  and realtime.messages.extension = 'presence'
);
