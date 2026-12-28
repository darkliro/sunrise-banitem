# sunrise-banitem

`sunrise-banitem` is an independent Rust implementation for Sunrise SDK 8.2.0 that blocks crash items, dupe items, and dangerous blocks on modded servers. It is hot-reloadable and ships a multi-case `sim.toml` scenario.

## Clean-room notice

This project is a clean-room Rust implementation targeting the Sunrise SDK 8.2.0 API. It contains zero upstream Java code and does not copy, link, or depend on any upstream Java plugin or Bukkit/Paper classes.

## Features

- Ban rules match exact namespaced item/block IDs (`gregtech:hv_macerator`), namespace wildcards (`gregtech:*`), and registry tags (`#gregtech:ores`, `#gregtech:*`) through `RegistryLookup`.
- Optional raw NBT component predicates match `ItemStack.raw_components` with exact scalar, list, and compound values.
- Per-action guards for `use`, `place`, `break`, `craft`, `pickup`, `drop`, and `all`, plus inventory click/move, prepare-craft, block dispense, and furnace smelt guards.
- Handles modded `InventoryKind::Custom { size }` containers with their exact slot capacity.
- Optional per-world restriction in persisted rules (`worlds`); world-less events never match world-scoped rules.
- Bypass permissions: `sunrise.banitem.bypass` (global) and `sunrise.banitem.bypass.<pattern>` (per rule).
- Rules persist atomically through the SDK `ConfigStore` (`banitem.json`) and are exposed via the `BanItemService` service registry entry.
- `BanItemService::panel_descriptor` (and `SunriseBanitemPlugin::panel_descriptor`) exposes a `PanelDescriptor` summarizing ban rules and recorded violation counts for the admin console.
- Commands (`sunrise.banitem.admin` required), alias `/bi`:
  - `/banitem add <pattern:pattern> [actions:actions] [reason:reason]`
  - `/banitem remove <pattern:pattern>`
  - `/banitem list`
  - `/banitem check <item:item> [action:action]`
  - `/banitem reload`

## Quick start

```sh
cargo generate-lockfile
cargo fmt --check
cargo test --locked --all-targets
cargo clippy --locked --all-targets -- -D warnings
sunrise-plugin check .
sunrise-plugin sim . --scenario sim.toml
sunrise-plugin bench . --ticks 5 --events-per-tick 4
sunrise-plugin pack . /tmp/sunrise-banitem.smod --release --locked
```

## License

PolyForm Shield License 1.0.0. See [LICENSE](LICENSE).
