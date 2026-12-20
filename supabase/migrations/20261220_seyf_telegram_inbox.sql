-- AYUB SEYF: Telegram orqali kelgan parollar uchun shifrlangan "pochta qutisi".
create table if not exists public.seyf_links (
  id uuid primary key default gen_random_uuid(),
  token_hash text not null,
  pub_jwk jsonb not null,
  code text unique,
  code_expires timestamptz,
  chat_id bigint unique,
  wizard jsonb,
  created_at timestamptz not null default now(),
  linked_at timestamptz
);
create table if not exists public.seyf_inbox (
  id bigserial primary key,
  link_id uuid not null references public.seyf_links(id) on delete cascade,
  draft text,
  field text,
  blob jsonb not null,
  created_at timestamptz not null default now()
);
create index if not exists seyf_inbox_link_idx on public.seyf_inbox(link_id);
alter table public.seyf_links enable row level security;
alter table public.seyf_inbox enable row level security;
revoke all on public.seyf_links from anon, authenticated;
revoke all on public.seyf_inbox from anon, authenticated;
