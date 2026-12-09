-- 美食地圖 food-map — 在 Supabase SQL Editor 整段貼上執行一次即可（可重複執行）
-- 權限設計：只有 food_members 裡的人能看/新增/修改；外人就算登入也什麼都讀不到。
-- 加成員用邀請碼（LINE 登入可能沒有 Email，所以不靠 Email 比對）。

-- ===== 成員 =====
create table if not exists food_members (
  user_id uuid primary key references auth.users(id) on delete cascade,
  display_name text,
  role text not null default 'editor' check (role in ('owner','editor')),
  joined_at timestamptz not null default now()
);

-- ===== 店家 =====
create table if not exists food_places (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  lat double precision not null,
  lng double precision not null,
  address text,
  category text,
  status text not null default 'want' check (status in ('want','been')),
  rating smallint check (rating between 1 and 5),
  price smallint check (price between 1 and 4),
  must_try text,
  notes text,
  visited_on date,
  photos text[] not null default '{}',
  created_by uuid references auth.users(id),
  updated_by uuid references auth.users(id),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  deleted_at timestamptz
);
create index if not exists food_places_alive on food_places (deleted_at);

-- ===== 修改紀錄（誰在什麼時候改了什麼，刪除可救回）=====
create table if not exists food_history (
  id bigint generated always as identity primary key,
  place_id uuid not null,
  action text not null,           -- insert / update / delete / restore
  snapshot jsonb not null,        -- 修改後（刪除時為刪除前）的完整資料
  by_user uuid,
  at timestamptz not null default now()
);
create index if not exists food_history_place on food_history (place_id, at desc);

-- ===== 邀請碼 =====
create table if not exists food_invites (
  code text primary key,
  created_by uuid references auth.users(id),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default now() + interval '7 days',
  used_by uuid references auth.users(id),
  used_at timestamptz
);

-- ===== 權限判斷 =====
create or replace function food_is_member() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from food_members where user_id = auth.uid());
$$;
create or replace function food_is_owner() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from food_members where user_id = auth.uid() and role = 'owner');
$$;

-- 用邀請碼加入（一次性、7 天內有效）
create or replace function food_join(invite_code text, name text) returns text
language plpgsql security definer set search_path = public as $$
declare inv food_invites;
begin
  if auth.uid() is null then return 'not_logged_in'; end if;
  if food_is_member() then return 'already_member'; end if;
  select * into inv from food_invites where code = invite_code for update;
  if inv.code is null then return 'invalid'; end if;
  if inv.used_by is not null then return 'used'; end if;
  if inv.expires_at < now() then return 'expired'; end if;
  insert into food_members (user_id, display_name, role) values (auth.uid(), nullif(trim(name), ''), 'editor');
  update food_invites set used_by = auth.uid(), used_at = now() where code = invite_code;
  return 'ok';
end $$;
grant execute on function food_join(text, text) to authenticated;

-- 寫入時自動填誰改的、改的時間，並記一筆歷史
create or replace function food_places_stamp() returns trigger
language plpgsql security definer set search_path = public as $$
declare act text;
begin
  if tg_op = 'INSERT' then
    new.created_by := auth.uid(); new.updated_by := auth.uid();
    new.created_at := now(); new.updated_at := now();
    act := 'insert';
  else
    new.created_by := old.created_by; new.created_at := old.created_at;
    new.updated_by := auth.uid(); new.updated_at := now();
    act := case
      when old.deleted_at is null and new.deleted_at is not null then 'delete'
      when old.deleted_at is not null and new.deleted_at is null then 'restore'
      else 'update' end;
  end if;
  insert into food_history (place_id, action, snapshot, by_user)
    values (new.id, act, to_jsonb(new), auth.uid());
  return new;
end $$;
drop trigger if exists food_places_stamp on food_places;
create trigger food_places_stamp before insert or update on food_places
  for each row execute function food_places_stamp();

-- ===== Row Level Security =====
alter table food_members enable row level security;
alter table food_places  enable row level security;
alter table food_history enable row level security;
alter table food_invites enable row level security;

drop policy if exists "members read" on food_members;
create policy "members read" on food_members for select using (food_is_member());
drop policy if exists "owner manage members" on food_members;
create policy "owner manage members" on food_members for delete using (food_is_owner() and role <> 'owner');
drop policy if exists "self rename" on food_members;
-- 改自己的暱稱走 RPC（只動 display_name，不能藉機改 role）
create or replace function food_set_name(name text) returns void
language sql security definer set search_path = public as $$
  update food_members set display_name = nullif(trim(name), '') where user_id = auth.uid();
$$;
grant execute on function food_set_name(text) to authenticated;

drop policy if exists "places read" on food_places;
create policy "places read" on food_places for select using (food_is_member());
drop policy if exists "places insert" on food_places;
create policy "places insert" on food_places for insert with check (food_is_member());
drop policy if exists "places update" on food_places;
create policy "places update" on food_places for update using (food_is_member()) with check (food_is_member());
-- 沒有 delete policy：刪除一律是設 deleted_at（軟刪除），資料永遠救得回來

drop policy if exists "history read" on food_history;
create policy "history read" on food_history for select using (food_is_member());

drop policy if exists "invites read" on food_invites;
create policy "invites read" on food_invites for select using (food_is_owner());
drop policy if exists "invites create" on food_invites;
create policy "invites create" on food_invites for insert with check (food_is_owner() and created_by = auth.uid());
drop policy if exists "invites delete" on food_invites;
create policy "invites delete" on food_invites for delete using (food_is_owner());

-- ===== 照片（私人 bucket，只有成員能看/上傳）=====
insert into storage.buckets (id, name, public) values ('food-photos', 'food-photos', false)
  on conflict (id) do nothing;
drop policy if exists "food photos read" on storage.objects;
create policy "food photos read" on storage.objects for select
  using (bucket_id = 'food-photos' and food_is_member());
drop policy if exists "food photos upload" on storage.objects;
create policy "food photos upload" on storage.objects for insert
  with check (bucket_id = 'food-photos' and food_is_member());

-- ===== 擁有者（你自己，跟投資 App 同一個帳號）=====
insert into food_members (user_id, display_name, role)
  values ('b612a9fe-9d8c-4c93-a6ce-d24f24d70499', null, 'owner')
  on conflict (user_id) do update set role = 'owner';
