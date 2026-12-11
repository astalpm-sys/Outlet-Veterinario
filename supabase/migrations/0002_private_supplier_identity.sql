-- Outlet Veterinario · privacidad del marketplace
-- El catálogo público expone solo campos comerciales autorizados.
-- La identidad y los datos del proveedor quedan fuera de la vista pública.

create or replace view public.public_catalog
with (security_barrier = true)
as
select
  p.id as product_id,
  p.name,
  p.description,
  p.presentation,
  p.species,
  p.storage_conditions,
  c.name as category,
  b.id as batch_id,
  b.batch_code,
  b.expiry_date,
  b.original_price_clp,
  b.sale_price_clp,
  (b.quantity_available - b.quantity_reserved) as available_quantity
from public.products p
join public.suppliers s on s.id = p.supplier_id
left join public.categories c on c.id = p.category_id
join public.product_batches b on b.product_id = p.id
where p.status = 'approved'
  and s.approval_status = 'approved'
  and p.sale_type <> 'medicine_blocked'
  and b.status = 'active'
  and (b.expiry_date is null or b.expiry_date >= current_date)
  and (b.quantity_available - b.quantity_reserved) > 0;

-- El navegador no consulta las tablas internas que contienen supplier_id.
revoke all on public.products from anon, authenticated;
revoke all on public.product_batches from anon, authenticated;
grant select on public.public_catalog to anon, authenticated;

-- La vista pública no entrega identificadores, razón social, ubicación ni contacto del proveedor.
-- Las operaciones de proveedores y administración deberán pasar por funciones de servidor
-- autenticadas que validen el rol y la propiedad del registro.
