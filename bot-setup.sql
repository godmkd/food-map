-- 讓 Claude 幫忙新增店家：在 Supabase SQL Editor 整段貼上執行一次
-- 原理：Claude 手上有一把鑰匙，資料庫只存它的雜湊（SHA-256），鑰匙本身不在這裡、
-- 也不在 GitHub。只能「新增／查詢店家」，不能刪除、不能動成員。
-- 不想用了：執行 delete from food_bot_keys; 鑰匙立刻失效。

create table if not exists food_bot_keys (
  key_hash text primary key,
  acts_as uuid not null references auth.users(id),   -- 新增的店會記在這個人名下
  label text,
  created_at timestamptz not null default now()
);
alter table food_bot_keys enable row level security;  -- 沒有任何 policy：前端完全讀不到

insert into food_bot_keys (key_hash, acts_as, label) values
  ('abfd982ef193f7b7b2d07329baa883ab6d982dbd84d3d74d16ce341b01426202', 'b612a9fe-9d8c-4c93-a6ce-d24f24d70499', 'Claude')
  on conflict (key_hash) do nothing;

-- 觸發器改成：沒有登入身分時（Claude 走這條），沿用函式指定的人當新增者
create or replace function food_places_stamp() returns trigger
language plpgsql security definer set search_path = public as $$
declare act text; who uuid := coalesce(auth.uid(), new.updated_by);
begin
  if tg_op = 'INSERT' then
    new.created_by := coalesce(auth.uid(), new.created_by); new.updated_by := who;
    new.created_at := now(); new.updated_at := now();
    act := 'insert';
  else
    new.created_by := old.created_by; new.created_at := old.created_at;
    new.updated_by := who; new.updated_at := now();
    act := case
      when old.deleted_at is null and new.deleted_at is not null then 'delete'
      when old.deleted_at is not null and new.deleted_at is null then 'restore'
      else 'update' end;
  end if;
  insert into food_history (place_id, action, snapshot, by_user)
    values (new.id, act, to_jsonb(new), who);
  return new;
end $$;

create or replace function food_bot_who(bot_key text) returns uuid
language sql stable security definer set search_path = public as $$
  select acts_as from food_bot_keys where key_hash = encode(sha256(convert_to(bot_key, 'UTF8')), 'hex');
$$;
revoke execute on function food_bot_who(text) from public, anon, authenticated;

-- 查目前所有店（Claude 用來避免重複新增）
create or replace function food_bot_list(bot_key text) returns setof food_places
language plpgsql stable security definer set search_path = public as $$
begin
  if food_bot_who(bot_key) is null then raise exception 'bad key'; end if;
  return query select * from food_places where deleted_at is null order by created_at;
end $$;

-- 新增一家店
create or replace function food_bot_add(bot_key text, place jsonb) returns uuid
language plpgsql security definer set search_path = public as $$
declare who uuid := food_bot_who(bot_key); new_id uuid;
begin
  if who is null then raise exception 'bad key'; end if;
  insert into food_places (name, lat, lng, address, category, status, rating, price, must_try, notes, visited_on, created_by, updated_by)
  values (place->>'name', (place->>'lat')::float8, (place->>'lng')::float8, place->>'address',
          coalesce(place->>'category', '其他'), coalesce(place->>'status', 'want'),
          (place->>'rating')::smallint, (place->>'price')::smallint, place->>'must_try', place->>'notes',
          (place->>'visited_on')::date, who, who)
  returning id into new_id;
  return new_id;
end $$;

grant execute on function food_bot_list(text) to anon;
grant execute on function food_bot_add(text, jsonb) to anon;
