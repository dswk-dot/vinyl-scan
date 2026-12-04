-- =====================================================================
-- Vinyl Smart Scan : base globale (Supabase / PostgreSQL)
-- À coller dans Supabase > SQL Editor > New query, puis "Run".
-- Principe : chaque utilisateur ne voit et ne supprime QUE ses lignes ;
-- le super admin (table "admins") voit tout. Aucune règle d'accès
-- n'existe pour "anon" : il faut être connecté.
-- =====================================================================

-- 1) Profils (un par utilisateur) + preuve du consentement ------------
create table if not exists public.profiles (
  id               uuid primary key references auth.users(id) on delete cascade,
  email            text,
  created_at       timestamptz not null default now(),
  consent_at       timestamptz,      -- date d'acceptation du partage (RGPD) ; NULL = pas de partage
  consent_version  text              -- version de la politique de confidentialité acceptée
);

-- 2) Super admins (géré uniquement depuis le SQL Editor) ---------------
create table if not exists public.admins (
  user_id uuid primary key references auth.users(id) on delete cascade
);

create or replace function public.is_admin()
returns boolean
language sql stable security definer set search_path = ''
as $$
  select exists (select 1 from public.admins where user_id = auth.uid());
$$;

-- 3) Scans / recherches (aucune notion de doublon ici) -----------------
create table if not exists public.scans (
  id          uuid primary key default gen_random_uuid(),
  user_id     uuid not null default auth.uid() references auth.users(id) on delete cascade,
  created_at  timestamptz not null default now(),
  kind        text not null check (kind in ('scan','saved')),  -- scan = identification, saved = disque enregistré
  artist      text,
  title       text,
  label       text,
  catno       text,
  country     text,
  year        text,
  format      text,
  mixes       text,
  barcode     text,
  confidence  text,
  extra       jsonb              -- champs libres (prix, audio, pressage...) pour plus tard
);
create index if not exists scans_user_idx    on public.scans (user_id, created_at desc);
create index if not exists scans_created_idx on public.scans (created_at desc);

-- 4) Création automatique du profil à l'inscription --------------------
create or replace function public.handle_new_user()
returns trigger
language plpgsql security definer set search_path = ''
as $$
begin
  insert into public.profiles (id, email) values (new.id, new.email)
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- 5) Sécurité au niveau des lignes (RLS) -------------------------------
alter table public.profiles enable row level security;
alter table public.admins   enable row level security;   -- aucune policy : invisible via l'API
alter table public.scans    enable row level security;

-- profils : chacun lit / modifie le sien ; l'admin lit tout
drop policy if exists "profil : lecture"       on public.profiles;
drop policy if exists "profil : création"      on public.profiles;
drop policy if exists "profil : modification"  on public.profiles;
create policy "profil : lecture"      on public.profiles for select to authenticated
  using (id = auth.uid() or public.is_admin());
create policy "profil : création"     on public.profiles for insert to authenticated
  with check (id = auth.uid());
create policy "profil : modification" on public.profiles for update to authenticated
  using (id = auth.uid()) with check (id = auth.uid());

-- scans : on n'insère que pour soi-même ET seulement si le consentement est donné
drop policy if exists "scans : insertion"   on public.scans;
drop policy if exists "scans : lecture"     on public.scans;
drop policy if exists "scans : suppression" on public.scans;
create policy "scans : insertion" on public.scans for insert to authenticated
  with check (
    user_id = auth.uid()
    and exists (select 1 from public.profiles p where p.id = auth.uid() and p.consent_at is not null)
  );
create policy "scans : lecture"     on public.scans for select to authenticated
  using (user_id = auth.uid() or public.is_admin());
create policy "scans : suppression" on public.scans for delete to authenticated
  using (user_id = auth.uid() or public.is_admin());
-- pas de policy "update" : une ligne envoyée ne peut plus être modifiée.

-- 6) "Supprimer mon compte et mes données" (droit à l'effacement) ------
create or replace function public.delete_my_account()
returns void
language plpgsql security definer set search_path = ''
as $$
begin
  delete from auth.users where id = auth.uid();   -- supprime aussi profil et scans (cascade)
end;
$$;

revoke all on function public.delete_my_account() from public, anon;
grant execute on function public.delete_my_account() to authenticated;
revoke all on function public.handle_new_user() from public, anon, authenticated;  -- fonction interne (trigger)
revoke all on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;

-- 7) Te nommer super admin (À FAIRE APRÈS ta première connexion à l'app) --
-- Remplace l'adresse par ton adresse Google, puis exécute SEULEMENT cette ligne :
-- insert into public.admins (user_id) select id from auth.users where email = 'TON_ADRESSE@gmail.com';

-- 8) Ajouts (collection 100 % Supabase) --------------------------------
alter table public.scans add column if not exists photo_path text;
drop policy if exists "scans : modification" on public.scans;
create policy "scans : modification" on public.scans for update to authenticated
  using (user_id = auth.uid()) with check (user_id = auth.uid());
-- Photos : bucket privé, un dossier par utilisateur
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('photos','photos',false,2097152,array['image/jpeg']) on conflict (id) do nothing;
drop policy if exists "photos : insertion" on storage.objects;
drop policy if exists "photos : lecture" on storage.objects;
drop policy if exists "photos : suppression" on storage.objects;
create policy "photos : insertion" on storage.objects for insert to authenticated
  with check (bucket_id='photos' and (storage.foldername(name))[1] = auth.uid()::text);
create policy "photos : lecture" on storage.objects for select to authenticated
  using (bucket_id='photos' and ((storage.foldername(name))[1] = auth.uid()::text or public.is_admin()));
create policy "photos : suppression" on storage.objects for delete to authenticated
  using (bucket_id='photos' and ((storage.foldername(name))[1] = auth.uid()::text or public.is_admin()));

-- 9) Classification des disques (BPM, tonalité, roue de Camelot, genre, année) -------
alter table public.scans
  add column if not exists bpm              numeric(5,1) check (bpm is null or (bpm between 40 and 220)),
  add column if not exists musical_key      text,
  add column if not exists camelot          text check (camelot is null or camelot ~ '^(1[0-2]|[1-9])[AB]$'),
  add column if not exists genre            text,
  add column if not exists release_year     int  check (release_year is null or (release_year between 1900 and 2100)),
  add column if not exists energy           smallint check (energy is null or (energy between 1 and 10)),
  add column if not exists tracks_class     jsonb,
  add column if not exists class_source     text,
  add column if not exists class_confidence text,
  add column if not exists class_at         timestamptz;
alter table public.scans
  add column if not exists camelot_num  smallint generated always as (nullif(regexp_replace(camelot,'[^0-9]','','g'),'')::smallint) stored,
  add column if not exists camelot_mode text     generated always as (nullif(right(camelot,1),'')) stored,
  add column if not exists decade       int      generated always as ((release_year/10)*10) stored;
create index if not exists scans_camelot_idx on public.scans (user_id, camelot_num, camelot_mode);
create index if not exists scans_decade_idx  on public.scans (user_id, decade);
