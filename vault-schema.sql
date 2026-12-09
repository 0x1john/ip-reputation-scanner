-- Run once in the Supabase SQL editor (new project for the scanner).
-- Stores AES-256-GCM encrypted API-key sets: id = 'team' or 'user:<email>'.
create table if not exists public.key_vault (
  id          text primary key,
  data        text not null,          -- ciphertext only ("v1:..."), encrypted by the proxy
  updated_by  text,
  updated_at  timestamptz not null default now()
);

-- Lock the table down: RLS on with NO policies, so the public anon key can do nothing.
-- Only the proxy (service_role key, kept in Render env) can read/write.
alter table public.key_vault enable row level security;
revoke all on public.key_vault from anon, authenticated;
