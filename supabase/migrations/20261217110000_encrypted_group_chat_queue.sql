alter table public.message_queue
  drop constraint if exists message_queue_body_check;

alter table public.message_queue
  add constraint message_queue_body_check
  check (char_length(body) between 1 and 250000);
