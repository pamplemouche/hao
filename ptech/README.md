# PTech Intel-only (fork pamplemouche/hao)

`intel_doctor.py` dit, avant tout téléchargement, quelles rows hao sont
satisfaisables depuis un cache PTech, téléchargeables au pin exact,
made-on-mac, ou release-asset-only (bloquantes sans release hao publiée).
`--place` copie dans `store/` uniquement les pièces sha256-vérifiées
(copie atomique, destination existante vérifiée, jamais écrasée).
OpenCore 1.0.8 (pin PTech) ne satisfait pas la row hao 1.0.5: averti.

Honnêteté (audit 2026-12-21): périmètre = toutes les rows de
`release-classes.json`, pas la clôture du profil mbp92. Statuts
`made-on-mac`, `recompilable-x86_64`, `producer-in-checkout`,
`present-unverified`, `cache-unverified` sont NON PROUVÉS sur la machine
courante (SDK macOS 26, codesign, hdiutil/aea non vérifiés): exit 0
seulement si rien n'est bloquant ni non prouvé, sinon 2. Les rows
`harvested` sont release-asset-only (inputs privés/récolte), les targets
arch `none`/`source` ne sont pas « recompilables », et seuls
`qemu_reference_efi`, `python_site` et `darwin27_kernel` déjà extrait ont
un producer portable Linux.

Tests: `python3 -m unittest ptech.test_intel_doctor`

## Profil runtime beta.1 explicite

`python3 ptech/intel_doctor.py --runtime beta1 [--cache DIR --verify]`
re-pin `hao_runtime` sur l'archive publique hao-runtime v0.0.1-beta.1
(497f126, preview non signée, sha vérifiés contre SHA256SUMS publié).
Profil: `ptech/profiles/mbp92-26B131-runtime-beta1.json`. Le stock a le
bon UUID cache famille A (262FA161); le fold-witness (31DA2287) ne
satisfait ni `hao_runtime_fold` ni `hao_runtime_fold_catalog`, mais ce
sont des rows dev/variante cache-catalog, non requises pour le profil
stock. Les 5 harvested sont des patches optionnels caches/app-metadata
(remplaçants déclaratifs `release/cache-requests/`), et
`efi_record_license` est présente dans le checkout au sha du pin:
en profil beta.1, 0 bloqueur, 7 optionnel/variante, 71 non prouvées. Recettes/boot avec 497f126 non prouvés par PTech:
le doctor classe la row non prouvée, jamais buildable.
