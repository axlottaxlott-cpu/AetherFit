create table if not exists public.consents (
  user_id uuid primary key references auth.users(id) on delete cascade,
  policy_version text not null,
  granted_at timestamptz not null default now(),
  withdrawn_at timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.consents enable row level security;

create policy "read own consent" on public.consents for select using (auth.uid() = user_id);
create policy "insert own consent" on public.consents for insert with check (auth.uid() = user_id);
create policy "update own consent" on public.consents for update using (auth.uid() = user_id) with check (auth.uid() = user_id);

grant select, insert, update on public.consents to authenticated;
revoke all on public.consents from anon;

create or replace function public.erase_my_health_data()
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
begin
  if uid is null then raise exception 'Not authenticated'; end if;
  delete from public.vaults where user_id = uid;
  update public.consents set withdrawn_at = now(), updated_at = now() where user_id = uid;
  return jsonb_build_object('ok', true, 'action', 'health_data_erased', 'erased_at', now());
end;
$$;

revoke all on function public.erase_my_health_data() from public;
grant execute on function public.erase_my_health_data() to authenticated;
