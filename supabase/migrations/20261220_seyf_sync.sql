-- AYUB SEYF: qurilmalar sinxroni (blob qurilmalarda shifrlangan).
create table if not exists public.seyf_sync (
  id uuid primary key default gen_random_uuid(),
  token_hash text not null,
  rev integer not null default 0,
  blob jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table public.seyf_sync enable row level security;
revoke all on public.seyf_sync from anon, authenticated;
