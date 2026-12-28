//! End-to-end lifecycle, event, command, and persistence tests for `sunrise-banitem`.

use std::sync::Arc;

use sunrise_banitem::{
    ADMIN_PERMISSION, BYPASS_PERMISSION, BanAction, BanItemService, BanRule, NbtPredicate,
    PANEL_ID, PLUGIN_NAME, RULES_FILE, SunriseBanitemPlugin, inventory_size,
};
use sunrise_plugin_sdk::actor::{CommandActor, VecMessageSink};
use sunrise_plugin_sdk::admin_panel::PanelWidget;
use sunrise_plugin_sdk::config::ConfigStore;
use sunrise_plugin_sdk::entity::{EntityId, EquipmentSlot};
use sunrise_plugin_sdk::event::{Cancellable, dispatch_event, dispatch_event_observe};
use sunrise_plugin_sdk::events::block::{BlockBreakEvent, BlockDispenseEvent, BlockPlaceEvent};
use sunrise_plugin_sdk::events::entity::EntityPickupItemEvent;
use sunrise_plugin_sdk::events::inventory::{
    CraftItemEvent, FurnaceSmeltEvent, InventoryClickEvent, InventoryMoveItemEvent,
    PrepareItemCraftEvent,
};
use sunrise_plugin_sdk::events::player::{
    EventResult, InteractAction, PlayerDropItemEvent, PlayerInteractEvent, PlayerQuitEvent,
};
use sunrise_plugin_sdk::identity::{InventoryId, PlayerId, PlayerRef, WorldId};
use sunrise_plugin_sdk::inventory::{ClickType, InventoryAction, InventoryKind};
use sunrise_plugin_sdk::item::{ItemStack, MaterialId};
use sunrise_plugin_sdk::live_host::LiveServerHost;
use sunrise_plugin_sdk::manager::{PluginManager, PluginState};
use sunrise_plugin_sdk::nbt::{NbtCompound, NbtValue};
use sunrise_plugin_sdk::pdc::NamespacedKey;
use sunrise_plugin_sdk::permission::{MapPermissionProvider, Tristate};
use sunrise_plugin_sdk::plugin::CommandResult;
use sunrise_plugin_sdk::spatial::{BlockPos, Location, Vec3};
use sunrise_plugin_sdk::world::{BlockState, MockWorld, World};

fn ok<T, E: std::fmt::Display>(result: Result<T, E>) -> T {
    match result {
        Ok(value) => value,
        Err(err) => panic!("unexpected error: {err}"),
    }
}

fn dispatch(
    host: &mut LiveServerHost,
    actor: &CommandActor,
    line: &str,
) -> (
    sunrise_plugin_sdk::error::SdkResult<CommandResult>,
    Vec<String>,
) {
    let dispatcher = std::mem::take(host.commands_mut());
    let mut sink = VecMessageSink::new();
    let result = dispatcher.dispatch(actor, host, line, &mut sink);
    *host.commands_mut() = dispatcher;
    (result, sink.messages().to_vec())
}

fn material(id: &str) -> MaterialId {
    ok(MaterialId::parse(id))
}

fn stack(id: &str, amount: u8) -> ItemStack {
    ok(ItemStack::new(material(id), amount))
}

fn place_event(world: &WorldId, player: PlayerId, block: &str) -> BlockPlaceEvent {
    BlockPlaceEvent {
        pos: BlockPos::new(4, 64, 4),
        world: world.clone(),
        block: BlockState::new(material(block)),
        replaced_state: BlockState::air(),
        player,
        hand: EquipmentSlot::Hand,
        cancelled: false,
    }
}

fn break_event(world: &WorldId, player: PlayerId, block: &str) -> BlockBreakEvent {
    BlockBreakEvent {
        pos: BlockPos::new(4, 64, 4),
        world: world.clone(),
        block: BlockState::new(material(block)),
        player,
        drop_items: true,
        exp_to_drop: 0,
        cancelled: false,
    }
}

fn interact_item_event(world: &WorldId, player: PlayerId, item: &str) -> PlayerInteractEvent {
    PlayerInteractEvent {
        player,
        world: world.clone(),
        action: InteractAction::RightClickAir,
        hand: EquipmentSlot::Hand,
        clicked_block: None,
        block_face: None,
        item: Some(stack(item, 1)),
        use_interacted_block: EventResult::Default,
        use_item_in_hand: EventResult::Default,
    }
}

fn interact_block_event(world: &WorldId, player: PlayerId, pos: BlockPos) -> PlayerInteractEvent {
    PlayerInteractEvent {
        player,
        world: world.clone(),
        action: InteractAction::RightClickBlock,
        hand: EquipmentSlot::Hand,
        clicked_block: Some(pos),
        block_face: None,
        item: None,
        use_interacted_block: EventResult::Default,
        use_item_in_hand: EventResult::Default,
    }
}

fn craft_event(player: PlayerId, result: &str) -> CraftItemEvent {
    CraftItemEvent {
        player,
        recipe_key: ok(NamespacedKey::minecraft("test_recipe")),
        result: Some(stack(result, 1)),
        click: ClickType::Left,
        action: InventoryAction::PickupAll,
        cancelled: false,
    }
}

fn prepare_craft_event(player: PlayerId, result: &str) -> PrepareItemCraftEvent {
    PrepareItemCraftEvent {
        player,
        recipe_key: Some(ok(NamespacedKey::minecraft("test_recipe"))),
        result: Some(stack(result, 1)),
        is_repair: false,
        cancelled: false,
    }
}

fn drop_event(player: PlayerId, item: &str) -> PlayerDropItemEvent {
    PlayerDropItemEvent {
        player,
        item: stack(item, 1),
        cancelled: false,
    }
}

fn pickup_event(entity: EntityId, item: &str) -> EntityPickupItemEvent {
    EntityPickupItemEvent {
        entity_id: entity,
        item_entity_id: EntityId::new(999),
        item: stack(item, 1),
        remaining: 0,
        cancelled: false,
    }
}

fn click_event(
    player: PlayerId,
    current: Option<&str>,
    cursor: Option<&str>,
) -> InventoryClickEvent {
    click_event_with_kind(player, InventoryKind::Chest(27), current, cursor)
}

fn click_event_with_kind(
    player: PlayerId,
    kind: InventoryKind,
    current: Option<&str>,
    cursor: Option<&str>,
) -> InventoryClickEvent {
    InventoryClickEvent {
        player,
        inventory_id: InventoryId::new(9),
        inventory_kind: kind,
        holder: None,
        title: None,
        clicked_section: None,
        slot: 0,
        raw_slot: 0,
        click: ClickType::Left,
        action: InventoryAction::PickupAll,
        current_item: current.map(|item| stack(item, 1)),
        cursor: cursor.map(|item| stack(item, 1)),
        hotbar_button: None,
        cancelled: false,
    }
}

fn move_item_event(world: &WorldId, item: &str) -> InventoryMoveItemEvent {
    InventoryMoveItemEvent {
        world: world.clone(),
        source_kind: InventoryKind::Chest(27),
        destination_kind: InventoryKind::Hopper,
        item: stack(item, 1),
        source_holder: None,
        destination_holder: None,
        source_slot: Some(0),
        destination_slot: Some(0),
        cancelled: false,
    }
}

fn move_item_event_with_kinds(
    world: &WorldId,
    source_kind: InventoryKind,
    destination_kind: InventoryKind,
    item: &str,
) -> InventoryMoveItemEvent {
    InventoryMoveItemEvent {
        world: world.clone(),
        source_kind,
        destination_kind,
        item: stack(item, 1),
        source_holder: None,
        destination_holder: None,
        source_slot: Some(0),
        destination_slot: Some(0),
        cancelled: false,
    }
}

fn dispense_event(world: &WorldId, item: &str) -> BlockDispenseEvent {
    BlockDispenseEvent {
        pos: BlockPos::new(2, 64, 2),
        world: world.clone(),
        item: stack(item, 1),
        velocity: Vec3::new(0.0, 0.0, 0.0),
        cancelled: false,
    }
}

fn smelt_event(world: &WorldId, source: &str, result: &str) -> FurnaceSmeltEvent {
    FurnaceSmeltEvent {
        world: world.clone(),
        block: BlockPos::new(2, 64, 2),
        source: stack(source, 1),
        result: stack(result, 1),
        cancelled: false,
    }
}

struct Booted {
    manager: PluginManager,
    host: LiveServerHost,
    service: Arc<BanItemService>,
}

fn boot(permissions: MapPermissionProvider) -> Booted {
    let plugin = SunriseBanitemPlugin::new();
    let service = plugin.service();
    let mut manager = PluginManager::new();
    ok(manager.register(Box::new(plugin)));
    let mut host = LiveServerHost::new();
    host.server_mut()
        .set_data_dir("/tmp/sunrise-banitem-test-data");
    host.server_mut()
        .set_permission_provider(Box::new(permissions));
    ok(manager.enable_all(&mut host));
    Booted {
        manager,
        host,
        service,
    }
}

#[test]
fn lifecycle_registers_command_service_and_all_event_listeners() {
    let mut booted = boot(MapPermissionProvider::new());
    assert_eq!(
        booted.manager.state(PLUGIN_NAME),
        Some(&PluginState::Enabled)
    );
    assert_eq!(booted.host.commands().command_count(), 1);
    assert_eq!(
        booted
            .host
            .event_bus()
            .listener_count_for::<BlockPlaceEvent>(),
        1
    );
    assert_eq!(
        booted
            .host
            .event_bus()
            .listener_count_for::<BlockBreakEvent>(),
        1
    );
    assert_eq!(
        booted
            .host
            .event_bus()
            .listener_count_for::<PlayerInteractEvent>(),
        1
    );
    assert_eq!(
        booted
            .host
            .event_bus()
            .listener_count_for::<CraftItemEvent>(),
        1
    );
    assert_eq!(
        booted
            .host
            .event_bus()
            .listener_count_for::<PrepareItemCraftEvent>(),
        1
    );
    assert_eq!(
        booted
            .host
            .event_bus()
            .listener_count_for::<PlayerDropItemEvent>(),
        1
    );
    assert_eq!(
        booted
            .host
            .event_bus()
            .listener_count_for::<EntityPickupItemEvent>(),
        1
    );
    assert_eq!(
        booted
            .host
            .event_bus()
            .listener_count_for::<InventoryClickEvent>(),
        1
    );
    assert_eq!(
        booted
            .host
            .event_bus()
            .listener_count_for::<InventoryMoveItemEvent>(),
        1
    );
    assert_eq!(
        booted
            .host
            .event_bus()
            .listener_count_for::<BlockDispenseEvent>(),
        1
    );
    assert_eq!(
        booted
            .host
            .event_bus()
            .listener_count_for::<FurnaceSmeltEvent>(),
        1
    );
    let registered = ok(booted.host.services().require::<BanItemService>());
    assert!(Arc::ptr_eq(&registered, &booted.service));

    let (result, messages) = dispatch(
        &mut booted.host,
        &CommandActor::console(),
        "/banitem add gregtech:hv_macerator place crash dupe machine",
    );
    assert!(matches!(result, Ok(CommandResult::Ok(Some(_)))));
    assert!(
        messages
            .iter()
            .any(|message| message.contains("Added ban rule 'gregtech:hv_macerator' (place)")),
        "{messages:?}"
    );
    assert_eq!(booted.service.list_rules()[0].reason, "crash dupe machine");
    assert!(!booted.service.is_dirty());
    let stored = ok(booted
        .host
        .server()
        .config()
        .load_raw(&format!("{PLUGIN_NAME}/{RULES_FILE}")));
    assert!(stored.is_some_and(|raw| raw.contains("gregtech:hv_macerator")));

    ok(booted.manager.disable_all(&mut booted.host));
    assert_eq!(
        booted.manager.state(PLUGIN_NAME),
        Some(&PluginState::Disabled)
    );
    assert_eq!(booted.host.commands().command_count(), 0);
    assert_eq!(booted.host.event_bus().listener_count(), 0);
    assert!(booted.host.services().is_empty());
}

#[test]
fn event_guards_block_actions_and_respect_bypasses() {
    let blocked_player = PlayerId::new(1);
    let per_pattern_bypass = PlayerId::new(2);
    let global_bypass = PlayerId::new(3);
    let mut permissions = MapPermissionProvider::new();
    permissions.set(
        per_pattern_bypass,
        format!("{BYPASS_PERMISSION}.gregtech:hv_macerator"),
        Tristate::True,
    );
    permissions.set(global_bypass, BYPASS_PERMISSION, Tristate::True);
    let mut booted = boot(permissions);

    let world = ok(WorldId::new("overworld"));
    let pick_pos = BlockPos::new(3, 64, 3);
    let mut mock_world = MockWorld::new(world.clone());
    ok(mock_world.set_block(pick_pos, BlockState::new(material("gregtech:crash_crate"))));
    let player_entity = ok(mock_world.spawn_player_entity(
        blocked_player,
        ok(NamespacedKey::minecraft("player")),
        Location::at(world.clone(), 0.5, 64.0, 0.5),
    ));
    booted.host.server_mut().add_world(mock_world);

    let (result, _) = dispatch(
        &mut booted.host,
        &CommandActor::console(),
        "/banitem add gregtech:hv_macerator place,break,use,craft,pickup,drop dupe",
    );
    assert!(matches!(result, Ok(CommandResult::Ok(Some(_)))));
    let (result, _) = dispatch(
        &mut booted.host,
        &CommandActor::console(),
        "/banitem add gregtech:crash_crate use crash",
    );
    assert!(matches!(result, Ok(CommandResult::Ok(Some(_)))));

    for player in [blocked_player, per_pattern_bypass, global_bypass] {
        let mut event = place_event(&world, player, "gregtech:hv_macerator");
        ok(dispatch_event(&mut booted.host, &mut event));
        assert_eq!(event.cancelled, player == blocked_player);
    }

    let mut break_blocked = break_event(&world, blocked_player, "gregtech:hv_macerator");
    ok(dispatch_event(&mut booted.host, &mut break_blocked));
    assert!(break_blocked.cancelled);

    let mut break_allowed = break_event(&world, blocked_player, "minecraft:stone");
    ok(dispatch_event(&mut booted.host, &mut break_allowed));
    assert!(!break_allowed.cancelled);

    let mut use_item = interact_item_event(&world, blocked_player, "gregtech:hv_macerator");
    ok(dispatch_event(&mut booted.host, &mut use_item));
    assert_eq!(use_item.use_item_in_hand, EventResult::Deny);
    assert_eq!(use_item.use_interacted_block, EventResult::Deny);

    let mut use_block = interact_block_event(&world, blocked_player, pick_pos);
    ok(dispatch_event(&mut booted.host, &mut use_block));
    assert!(use_block.is_cancelled());

    let mut use_bypassed = interact_item_event(&world, per_pattern_bypass, "gregtech:hv_macerator");
    ok(dispatch_event(&mut booted.host, &mut use_bypassed));
    assert!(!use_bypassed.is_cancelled());

    let mut craft = craft_event(blocked_player, "gregtech:hv_macerator");
    ok(dispatch_event(&mut booted.host, &mut craft));
    assert!(craft.cancelled);

    let mut craft_ok = craft_event(blocked_player, "gregtech:circuit");
    ok(dispatch_event(&mut booted.host, &mut craft_ok));
    assert!(!craft_ok.cancelled);

    let mut prepare_craft = prepare_craft_event(blocked_player, "gregtech:hv_macerator");
    ok(dispatch_event(&mut booted.host, &mut prepare_craft));
    assert!(prepare_craft.cancelled);

    let mut prepare_craft_ok = prepare_craft_event(blocked_player, "gregtech:circuit");
    ok(dispatch_event(&mut booted.host, &mut prepare_craft_ok));
    assert!(!prepare_craft_ok.cancelled);

    let mut drop = drop_event(blocked_player, "gregtech:hv_macerator");
    ok(dispatch_event(&mut booted.host, &mut drop));
    assert!(drop.cancelled);

    let mut pickup = pickup_event(player_entity, "gregtech:hv_macerator");
    ok(dispatch_event(&mut booted.host, &mut pickup));
    assert!(pickup.cancelled);

    let mut pickup_ok = pickup_event(player_entity, "minecraft:dirt");
    ok(dispatch_event(&mut booted.host, &mut pickup_ok));
    assert!(!pickup_ok.cancelled);

    let mut quit = PlayerQuitEvent {
        player: blocked_player,
        quit_message: None,
    };
    ok(dispatch_event_observe(&mut booted.host, &mut quit));
    ok(booted.manager.disable_all(&mut booted.host));
}

#[test]
fn commands_require_admin_and_support_check_list_remove_reload() {
    let player = PlayerId::new(42);
    let mut booted = boot(MapPermissionProvider::new());
    let actor = CommandActor::player(PlayerRef::new(player, "Player"), None);

    let (denied, messages) = dispatch(&mut booted.host, &actor, "/banitem list");
    assert!(denied.is_err());
    assert!(
        messages
            .iter()
            .any(|message| message.contains("sunrise.banitem.admin")),
        "{messages:?}"
    );
    drop(booted);

    let mut permissions = MapPermissionProvider::new();
    permissions.set(player, ADMIN_PERMISSION, Tristate::True);
    let mut booted = boot(permissions);
    let actor = CommandActor::player(PlayerRef::new(player, "Player"), None);

    let (result, messages) = dispatch(&mut booted.host, &actor, "/banitem list");
    assert!(matches!(result, Ok(CommandResult::Ok(Some(_)))));
    assert!(messages[0].contains("No ban rules configured."));

    let (result, _) = dispatch(
        &mut booted.host,
        &actor,
        "/banitem add gregtech:* craft,drop dupe exploit",
    );
    assert!(matches!(result, Ok(CommandResult::Ok(Some(_)))));
    assert_eq!(booted.service.list_rules().len(), 1);
    assert_eq!(booted.service.list_rules()[0].reason, "dupe exploit");

    let (result, messages) = dispatch(
        &mut booted.host,
        &actor,
        "/banitem check gregtech:hv_macerator craft",
    );
    assert!(matches!(result, Ok(CommandResult::Ok(Some(_)))));
    assert!(messages[0].contains("Banned: gregtech:hv_macerator"));

    let (result, messages) = dispatch(
        &mut booted.host,
        &actor,
        "/banitem check gregtech:hv_macerator place",
    );
    assert!(matches!(result, Ok(CommandResult::Ok(Some(_)))));
    assert!(messages[0].contains("not banned"));

    let (result, messages) = dispatch(&mut booted.host, &actor, "/banitem list");
    assert!(matches!(result, Ok(CommandResult::Ok(Some(_)))));
    assert!(messages[0].contains("gregtech:* [craft,drop] - dupe exploit"));

    let payload = r#"{"version":1,"rules":[{"pattern":"bettermod:crash","actions":["place"],"reason":"hot reload"}]}"#;
    ok(booted
        .host
        .server()
        .config()
        .save_raw(&format!("{PLUGIN_NAME}/{RULES_FILE}"), payload));
    let (result, messages) = dispatch(&mut booted.host, &actor, "/banitem reload");
    assert!(matches!(result, Ok(CommandResult::Ok(Some(_)))));
    assert!(messages[0].contains("Reloaded 1 ban rule(s)"));
    assert_eq!(booted.service.list_rules()[0].pattern, "bettermod:crash");

    let (result, _) = dispatch(&mut booted.host, &actor, "/banitem remove bettermod:crash");
    assert!(matches!(result, Ok(CommandResult::Ok(Some(_)))));
    assert!(booted.service.list_rules().is_empty());

    let (result, _) = dispatch(&mut booted.host, &actor, "/banitem");
    assert!(matches!(result, Ok(CommandResult::Ok(Some(_)))));
}

#[test]
fn rules_persist_across_disable_and_fresh_plugin_enable() {
    let mut booted = boot(MapPermissionProvider::new());
    let (result, _) = dispatch(
        &mut booted.host,
        &CommandActor::console(),
        "/banitem add gregtech:hv_macerator break persistent",
    );
    assert!(matches!(result, Ok(CommandResult::Ok(Some(_)))));
    ok(booted.manager.disable_all(&mut booted.host));
    drop(booted.manager);

    let plugin = SunriseBanitemPlugin::new();
    let service = plugin.service();
    let mut manager = PluginManager::new();
    ok(manager.register(Box::new(plugin)));
    ok(manager.enable_all(&mut booted.host));
    assert_eq!(service.list_rules().len(), 1);
    assert_eq!(service.list_rules()[0].pattern, "gregtech:hv_macerator");
    assert_eq!(service.list_rules()[0].reason, "persistent");
    ok(manager.disable_all(&mut booted.host));
}

#[test]
fn inventory_dispense_and_smelt_guards_block_banned_items() {
    let player = PlayerId::new(21);
    let mut booted = boot(MapPermissionProvider::new());
    let world = ok(WorldId::new("overworld"));
    let (result, _) = dispatch(
        &mut booted.host,
        &CommandActor::console(),
        "/banitem add gregtech:* all crash",
    );
    assert!(matches!(result, Ok(CommandResult::Ok(Some(_)))));

    let mut click_current = click_event(player, Some("gregtech:hv_macerator"), None);
    ok(dispatch_event(&mut booted.host, &mut click_current));
    assert!(click_current.cancelled);

    let mut click_cursor = click_event(
        player,
        Some("minecraft:stone"),
        Some("gregtech:hv_macerator"),
    );
    ok(dispatch_event(&mut booted.host, &mut click_cursor));
    assert!(click_cursor.cancelled);

    let mut click_ok = click_event(player, Some("minecraft:stone"), None);
    ok(dispatch_event(&mut booted.host, &mut click_ok));
    assert!(!click_ok.cancelled);

    let mut move_blocked = move_item_event(&world, "gregtech:hv_macerator");
    ok(dispatch_event(&mut booted.host, &mut move_blocked));
    assert!(move_blocked.cancelled);

    let mut move_ok = move_item_event(&world, "minecraft:stone");
    ok(dispatch_event(&mut booted.host, &mut move_ok));
    assert!(!move_ok.cancelled);

    let mut dispense_blocked = dispense_event(&world, "gregtech:hv_macerator");
    ok(dispatch_event(&mut booted.host, &mut dispense_blocked));
    assert!(dispense_blocked.cancelled);

    let mut dispense_ok = dispense_event(&world, "minecraft:stone");
    ok(dispatch_event(&mut booted.host, &mut dispense_ok));
    assert!(!dispense_ok.cancelled);

    let mut smelt_result_blocked =
        smelt_event(&world, "minecraft:raw_iron", "gregtech:hv_macerator");
    ok(dispatch_event(&mut booted.host, &mut smelt_result_blocked));
    assert!(smelt_result_blocked.cancelled);

    let mut smelt_source_blocked =
        smelt_event(&world, "gregtech:hv_macerator", "minecraft:iron_ingot");
    ok(dispatch_event(&mut booted.host, &mut smelt_source_blocked));
    assert!(smelt_source_blocked.cancelled);

    let mut smelt_ok = smelt_event(&world, "minecraft:raw_iron", "minecraft:iron_ingot");
    ok(dispatch_event(&mut booted.host, &mut smelt_ok));
    assert!(!smelt_ok.cancelled);

    ok(booted.manager.disable_all(&mut booted.host));
}

#[test]
fn world_scoped_rules_do_not_block_world_less_events() {
    let player = PlayerId::new(22);
    let mut booted = boot(MapPermissionProvider::new());
    let payload = r#"{"version":1,"rules":[{"pattern":"gregtech:*","actions":["all"],"worlds":["nether"],"reason":"nether only"}]}"#;
    ok(booted
        .host
        .server()
        .config()
        .save_raw(&format!("{PLUGIN_NAME}/{RULES_FILE}"), payload));
    let (result, _) = dispatch(
        &mut booted.host,
        &CommandActor::console(),
        "/banitem reload",
    );
    assert!(matches!(result, Ok(CommandResult::Ok(Some(_)))));

    let mut craft = craft_event(player, "gregtech:hv_macerator");
    ok(dispatch_event(&mut booted.host, &mut craft));
    assert!(!craft.cancelled);

    let mut drop = drop_event(player, "gregtech:hv_macerator");
    ok(dispatch_event(&mut booted.host, &mut drop));
    assert!(!drop.cancelled);

    let overworld = ok(WorldId::new("overworld"));
    let mut place_overworld = place_event(&overworld, player, "gregtech:hv_macerator");
    ok(dispatch_event(&mut booted.host, &mut place_overworld));
    assert!(!place_overworld.cancelled);

    let nether = ok(WorldId::new("nether"));
    let mut place_nether = place_event(&nether, player, "gregtech:hv_macerator");
    ok(dispatch_event(&mut booted.host, &mut place_nether));
    assert!(place_nether.cancelled);

    ok(booted.manager.disable_all(&mut booted.host));
}

fn stack_with_raw(id: &str, raw_components: NbtCompound) -> ItemStack {
    stack(id, 1).with_raw_components(raw_components)
}

#[test]
fn custom_inventory_containers_are_guarded_without_clamping() {
    let player = PlayerId::new(31);
    let mut booted = boot(MapPermissionProvider::new());
    let world = ok(WorldId::new("overworld"));
    let (result, _) = dispatch(
        &mut booted.host,
        &CommandActor::console(),
        "/banitem add gregtech:* all crash",
    );
    assert!(matches!(result, Ok(CommandResult::Ok(Some(_)))));
    assert_eq!(inventory_size(InventoryKind::Custom { size: 500 }), 500);

    let custom_click = click_event_with_kind(
        player,
        InventoryKind::Custom { size: 45 },
        Some("gregtech:hv_macerator"),
        None,
    );
    let mut custom_click = custom_click;
    ok(dispatch_event(&mut booted.host, &mut custom_click));
    assert!(custom_click.cancelled);

    let mut custom_move = move_item_event_with_kinds(
        &world,
        InventoryKind::Custom { size: 500 },
        InventoryKind::Custom { size: 12 },
        "gregtech:hv_macerator",
    );
    ok(dispatch_event(&mut booted.host, &mut custom_move));
    assert!(custom_move.cancelled);

    let mut custom_move_ok = move_item_event_with_kinds(
        &world,
        InventoryKind::Custom { size: 500 },
        InventoryKind::Custom { size: 12 },
        "minecraft:stone",
    );
    ok(dispatch_event(&mut booted.host, &mut custom_move_ok));
    assert!(!custom_move_ok.cancelled);

    let panel = booted.service.panel_descriptor();
    assert_eq!(panel.id, PANEL_ID);
    assert!(panel.widgets.iter().any(|widget| matches!(
        widget,
        PanelWidget::Metric { label, value, .. } if label == "violations" && *value >= 2.0
    )));

    ok(booted.manager.disable_all(&mut booted.host));
}

#[test]
fn raw_component_predicate_guards_matching_item_stacks() {
    let player = PlayerId::new(32);
    let mut booted = boot(MapPermissionProvider::new());
    let rule = ok(BanRule::new(
        "gregtech:unstable_ingot",
        ok(sunrise_banitem::parse_action_set("drop")),
        "nbt",
    ))
    .with_raw_component("custom:charge", NbtPredicate::Int(7));
    let _ = booted.service.add_rule(rule);

    let mut raw = NbtCompound::new();
    raw.insert("custom:charge", NbtValue::Int(7));
    let mut matching = PlayerDropItemEvent {
        player,
        item: stack_with_raw("gregtech:unstable_ingot", raw),
        cancelled: false,
    };
    ok(dispatch_event(&mut booted.host, &mut matching));
    assert!(matching.cancelled);

    let mut wrong_raw = NbtCompound::new();
    wrong_raw.insert("custom:charge", NbtValue::Int(8));
    let mut mismatched = PlayerDropItemEvent {
        player,
        item: stack_with_raw("gregtech:unstable_ingot", wrong_raw),
        cancelled: false,
    };
    ok(dispatch_event(&mut booted.host, &mut mismatched));
    assert!(!mismatched.cancelled);

    let mut plain = drop_event(player, "gregtech:unstable_ingot");
    ok(dispatch_event(&mut booted.host, &mut plain));
    assert!(!plain.cancelled);

    ok(booted.manager.disable_all(&mut booted.host));
}

#[test]
fn wildcard_rules_can_be_constructed_with_worlds_and_checked() {
    let rule = ok(BanRule::new(
        "gregtech:*",
        ok(sunrise_banitem::parse_action_set("place")),
        "crash",
    ))
    .with_worlds(Some(vec!["overworld".to_owned()]));
    let service = BanItemService::new();
    let _ = service.add_rule(rule);
    assert!(
        service
            .find_match(
                "gregtech:hv_macerator",
                Some(BanAction::Place),
                Some("world")
            )
            .is_none()
    );
    assert!(
        service
            .find_match(
                "gregtech:hv_macerator",
                Some(BanAction::Place),
                Some("overworld")
            )
            .is_some()
    );
}
