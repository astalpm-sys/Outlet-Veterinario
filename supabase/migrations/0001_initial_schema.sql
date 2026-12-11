-- Outlet Veterinario · esquema inicial
-- PostgreSQL / Supabase. Esta migración crea la estructura base; no activa pagos.
create extension if not exists pgcrypto;

create type public.app_role as enum ('buyer', 'supplier', 'admin');
create type public.product_status as enum ('draft', 'pending_review', 'approved', 'rejected', 'blocked', 'archived');
create type public.batch_status as enum ('active', 'held', 'expired', 'depleted');
create type public.order_status as enum ('pending_payment', 'paid', 'preparing', 'shipped', 'delivered', 'cancelled', 'refunded');

create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null default '',
  phone text,
  role public.app_role not null default 'buyer',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- El perfil se crea automáticamente; el rol siempre parte como comprador.
create function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = ''
as $$
begin
  insert into public.profiles (id, full_name, role)
  values (new.id, coalesce(new.raw_user_meta_data ->> 'full_name', ''), 'buyer');
  return new;
end;
$$;

create trigger on_auth_user_created
after insert on auth.users
for each row execute procedure public.handle_new_user();

create table public.suppliers (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null unique references public.profiles(id) on delete restrict,
  legal_name text not null,
  trade_name text,
  tax_id text,
  contact_email text not null,
  contact_phone text,
  region text,
  address text,
  approval_status text not null default 'pending'
    check (approval_status in ('pending', 'approved', 'rejected', 'suspended')),
  reviewed_at timestamptz,
  reviewed_by uuid references public.profiles(id),
  created_at timestamptz not null default now()
);

create table public.categories (
  id uuid primary key default gen_random_uuid(),
  name text not null unique,
  slug text not null unique,
  is_active boolean not null default true
);

create table public.products (
  id uuid primary key default gen_random_uuid(),
  supplier_id uuid not null references public.suppliers(id) on delete restrict,
  category_id uuid references public.categories(id),
  name text not null,
  description text,
  presentation text,
  species text[] not null default '{}',
  sale_type text not null default 'general'
    check (sale_type in ('general', 'restricted', 'medicine_blocked')),
  storage_conditions text,
  status public.product_status not null default 'draft',
  submitted_at timestamptz,
  reviewed_at timestamptz,
  reviewed_by uuid references public.profiles(id),
  rejection_reason text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- Cada lote tiene su propio vencimiento, precio y stock: no mezclar vencimientos.
create table public.product_batches (
  id uuid primary key default gen_random_uuid(),
  product_id uuid not null references public.products(id) on delete restrict,
  batch_code text not null,
  expiry_date date,
  original_price_clp bigint not null check (original_price_clp >= 0),
  sale_price_clp bigint not null check (sale_price_clp >= 0),
  quantity_available integer not null default 0 check (quantity_available >= 0),
  quantity_reserved integer not null default 0 check (quantity_reserved >= 0),
  status public.batch_status not null default 'active',
  created_at timestamptz not null default now(),
  unique (product_id, batch_code),
  check (sale_price_clp <= original_price_clp),
  check (quantity_reserved <= quantity_available)
);

create table public.orders (
  id uuid primary key default gen_random_uuid(),
  buyer_id uuid not null references public.profiles(id) on delete restrict,
  status public.order_status not null default 'pending_payment',
  currency char(3) not null default 'CLP',
  subtotal_clp bigint not null default 0 check (subtotal_clp >= 0),
  shipping_clp bigint not null default 0 check (shipping_clp >= 0),
  total_clp bigint not null default 0 check (total_clp >= 0),
  shipping_name text,
  shipping_phone text,
  shipping_address text,
  shipping_region text,
  payment_provider text,
  payment_reference text,
  created_at timestamptz not null default now(),
  paid_at timestamptz
);

create table public.order_items (
  id uuid primary key default gen_random_uuid(),
  order_id uuid not null references public.orders(id) on delete restrict,
  batch_id uuid not null references public.product_batches(id) on delete restrict,
  supplier_id uuid not null references public.suppliers(id) on delete restrict,
  product_name_snapshot text not null,
  batch_code_snapshot text not null,
  expiry_date_snapshot date,
  quantity integer not null check (quantity > 0),
  unit_price_clp bigint not null check (unit_price_clp >= 0),
  line_total_clp bigint not null check (line_total_clp >= 0),
  created_at timestamptz not null default now()
);

create index products_status_idx on public.products(status);
create index products_supplier_idx on public.products(supplier_id);
create index batches_product_expiry_idx on public.product_batches(product_id, expiry_date);
create index orders_buyer_created_idx on public.orders(buyer_id, created_at desc);
create index order_items_supplier_idx on public.order_items(supplier_id);

-- Helper de autorización. No permite que el usuario se autodesigne administrador.
create function public.is_admin()
returns boolean language sql stable security definer set search_path = ''
as $$
  select exists (
    select 1 from public.profiles
    where id = (select auth.uid()) and role = 'admin'
  );
$$;

alter table public.profiles enable row level security;
alter table public.suppliers enable row level security;
alter table public.categories enable row level security;
alter table public.products enable row level security;
alter table public.product_batches enable row level security;
alter table public.orders enable row level security;
alter table public.order_items enable row level security;

-- Perfiles: cada persona ve/edita sus datos; admin puede gestionar todos.
create policy "profiles_read_own_or_admin" on public.profiles
for select to authenticated using (id = (select auth.uid()) or public.is_admin());
create policy "profiles_update_own_or_admin" on public.profiles
for update to authenticated using (id = (select auth.uid()) or public.is_admin())
with check ((id = (select auth.uid()) and role = 'buyer') or public.is_admin());

-- Proveedores: el solicitante ve sus datos; solo admin aprueba/suspende.
create policy "suppliers_read_own_or_admin" on public.suppliers
for select to authenticated using (user_id = (select auth.uid()) or public.is_admin());
create policy "suppliers_apply" on public.suppliers
for insert to authenticated with check (user_id = (select auth.uid()));
create policy "suppliers_update_own_pending_or_admin" on public.suppliers
for update to authenticated using ((user_id = (select auth.uid()) and approval_status = 'pending') or public.is_admin())
with check ((user_id = (select auth.uid()) and approval_status = 'pending') or public.is_admin());

-- Categorías activas visibles públicamente; administración exclusiva.
create policy "categories_public_read" on public.categories
for select to anon, authenticated using (is_active or public.is_admin());
create policy "categories_admin_manage" on public.categories
for all to authenticated using (public.is_admin()) with check (public.is_admin());

-- Catálogo público: solo productos aprobados y con proveedor aprobado.
create policy "products_public_approved_read" on public.products
for select to anon, authenticated using (
  (status = 'approved' and exists (
    select 1 from public.suppliers s where s.id = supplier_id and s.approval_status = 'approved'
  )) or public.is_admin()
  or exists (select 1 from public.suppliers s where s.id = supplier_id and s.user_id = (select auth.uid()))
);
create policy "products_supplier_insert" on public.products
for insert to authenticated with check (
  exists (select 1 from public.suppliers s where s.id = supplier_id and s.user_id = (select auth.uid()) and s.approval_status = 'approved')
);
create policy "products_supplier_update_draft_or_admin" on public.products
for update to authenticated using (
  public.is_admin() or exists (
    select 1 from public.suppliers s where s.id = supplier_id and s.user_id = (select auth.uid())
  )
) with check (
  public.is_admin() or (status in ('draft', 'pending_review') and exists (
    select 1 from public.suppliers s where s.id = supplier_id and s.user_id = (select auth.uid()) and s.approval_status = 'approved'
  ))
);
create policy "products_admin_delete" on public.products
for delete to authenticated using (public.is_admin());

-- Lotes: público solo consulta lotes activos/no vencidos de productos aprobados.
create policy "batches_public_read" on public.product_batches
for select to anon, authenticated using (
  (status = 'active' and (expiry_date is null or expiry_date >= current_date) and exists (
    select 1 from public.products p join public.suppliers s on s.id = p.supplier_id
    where p.id = product_id and p.status = 'approved' and s.approval_status = 'approved'
  )) or public.is_admin()
  or exists (select 1 from public.products p join public.suppliers s on s.id = p.supplier_id where p.id = product_id and s.user_id = (select auth.uid()))
);
create policy "batches_supplier_manage_or_admin" on public.product_batches
for all to authenticated using (
  public.is_admin() or exists (
    select 1 from public.products p join public.suppliers s on s.id = p.supplier_id
    where p.id = product_id and s.user_id = (select auth.uid())
  )
) with check (
  public.is_admin() or exists (
    select 1 from public.products p join public.suppliers s on s.id = p.supplier_id
    where p.id = product_id and s.user_id = (select auth.uid()) and p.status in ('draft', 'pending_review')
  )
);

-- Los pedidos se crean y actualizan desde funciones de servidor, no desde el navegador.
create policy "orders_buyer_or_admin_read" on public.orders
for select to authenticated using (buyer_id = (select auth.uid()) or public.is_admin());
create policy "orders_supplier_read" on public.orders
for select to authenticated using (
  exists (select 1 from public.order_items oi join public.suppliers s on s.id = oi.supplier_id
    where oi.order_id = id and s.user_id = (select auth.uid()))
);
create policy "order_items_buyer_supplier_admin_read" on public.order_items
for select to authenticated using (
  exists (select 1 from public.orders o where o.id = order_id and o.buyer_id = (select auth.uid()))
  or exists (select 1 from public.suppliers s where s.id = supplier_id and s.user_id = (select auth.uid()))
  or public.is_admin()
);

-- No se crean políticas de escritura directa para órdenes/items: el backend deberá
-- validar precio, stock, vencimiento, proveedor y reservar inventario en una transacción.
