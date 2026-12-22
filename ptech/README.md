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
en profil beta.1, 0 bloqueur, 7 optionnel/variante, 60 non prouvées. Recettes/boot avec 497f126 non prouvés par PTech:
le doctor classe la row non prouvée, jamais buildable.

## Portabilité Linux des 20 made-on-mac + 8 producer-in-checkout (2026-12-21)

Exécuté sous Linux x86_64, python3.12 (shebangs `python3.14` contournés),
umask 022, inputs simulés: **11 producers prouvés** (`producer-linux-proven`,
inputs réels à fournir, sha pinné non reproduit): `python_site`,
`qemu_reference_efi` (tests checkout, store réel absent donc 1 skip chacun),
`darwin27_kernel` (packaging seul, extraction IPSW en amont non prouvée),
`live_text_inputs` (copie/plist/hash), `efi_record` (tests 5/7; `ready()`
consommateur casse sur `/sbin/mount`), `oclp_source` et
`netboot_booter_source` (git seul), `shared_cache_builder` +
`swift_metadata_catalog` (`package()` simulé, tests catalogue/filter),
`kernel_repair_efi` (tests kernel/fixes 9 ok/1 skip KDK) et
`kernel_repair_binding` (parsing Mach-O pur).

**17 Mac-only tels quels** (outil exact dans `MAC_ONLY` du doctor):
`golden_gate_basesystem` (`/usr/bin/aea`), `golden_gate_installer_art`
(`hdiutil`; tar pur si arbre extrait, simulé), `golden_gate_userspace`
(`cp -c` APFS + ipsw pinné macOS), `hello_metallib_golden_gate`,
`metallib_repairs_golden_gate`, `metal_quad_runtime_golden_gate` (workers
Mach-O de la hao app), `oclp_hardware` (`ditto`), `tahoe_basesystem`,
`tahoe_kmutil`, `tahoe_os_cache_x86_64h` (`hdiutil`/`aa`/`xar`/`lsbom`),
les 5 `tahoe_*_donors` (arbre donor + manifest xattrs/flags hôte;
`tahoe_native_donors` en plus `codesign` cache CoreWiFi; tests tahoe-donors
7 erreurs Linux sur `chflags`), `tahoe_kc_builder` (`codesign`),
`shared_cache_witness_template` (`ld64 -segaddr`, linker Xcode).
Shims possibles (`ditto`→copie, `cp -c`→reflink, arbre déjà extrait) non
promis: bytes pinnés exacts non prouvés à travers eux.

## build-image x86_64 (2026-12-22)
`python3 ptech/build_image_x86.py [--cache DIR] [--verify-store]
[--execute [--allow-unproven] [--skip-store-verify]]` réécrit
l'orchestration hao `build-image --checkout` en Intel-only, dans
l'ordre de `plan/job/image.go`: preflight (Darwin x86_64 seul, arm64/
Rosetta/Linux refusés; outils APFS cryptex; nom de bundle
`validBundleName`; sortie absente et hors `store/`; 60 Gio work +
20 Gio sortie, 80 si même volume), doctor restreint à la clôture,
clôture store, puis délégation au hao-app x86_64 du fork
(`--dry-run` d'abord, kit, assemble APFS target.img, bundle), et
vérification du bundle produit (IMAGE ssdstream1, sha256.*, index.bin,
stream.NNN, build/modèle).

Clôture: les 41 rows requises de mbp92-26B131 viennent de
`ci/testdata/assemblies_baseline.json` (`kit.RequiredRows`, gardé par
le test de parité Go; dérive profil/baseline = refus, pas d'estimation),
résolues via les locks `release/inputs` (golden/donor/common, premier
gagnant) et exigées présentes à leur chemin store pinné.
`--verify-store` (défaut sur `--execute`) sha256-vérifie chaque row
comme `plan/place.Row.Check`: sha fichier ou hash d'arbre dossier
(directives `# hash: payload-only/without/release-files` honorées,
croisé contre `release/lock.py`). Le hao-app (et `--volgroup`) doit
être un Mach-O avec slice x86_64, en-tête parsé: un binaire arm64-only
est refusé. Dry-run par défaut et pur: rien n'est exécuté ni écrit,
exit 0 seulement si buildable, sinon 2 avec le plan JSON complet.
`--allow-unproven` ne lève que la classification doctor « non prouvé »
des rows de la clôture, jamais une row manquante ou au sha faux.
`--runtime beta1` ne re-pin que le doctor: le payload beta.1 ne
satisfait pas le lock `hao_runtime` (chemin/sha inchangés), averti dans
le plan. L'assemble APFS/cryptex/kmutil/bless reste délégué au hao-app
(macOS-only, non réimplémenté). Bundle seulement, aucun effacement
disque, aucun boot prouvé. État 2026-12-22 sur ce checkout: 40/41 rows
manquantes (store absent), bloqueur doctor `hao_runtime` en pin,
30 rows de clôture non prouvées: non buildable, refus propre.
Tests: `python3 -m unittest ptech.test_build_image_x86` (19 tests,
fixtures synthétiques: faux root/Mach-O/bundle, aucun Mac requis)
