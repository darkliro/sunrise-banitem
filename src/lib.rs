#![forbid(unsafe_code)]
//! sunrise-banitem - hot-reloadable crash/dupe item and block banlist for modded Sunrise servers.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use serde::{Deserialize, Serialize};
use sunrise_plugin_sdk::actor::MessageSink;
use sunrise_plugin_sdk::brigadier::ArgumentType;
use sunrise_plugin_sdk::command::{ArgSpec, CommandContext, CommandSpec};
use sunrise_plugin_sdk::config::{ConfigStore, ScopedConfigStore};
use sunrise_plugin_sdk::error::{SdkError, SdkResult};
use sunrise_plugin_sdk::event::{Cancellable, EventPriority};
use sunrise_plugin_sdk::events::block::{BlockBreakEvent, BlockDispenseEvent, BlockPlaceEvent};
use sunrise_plugin_sdk::events::entity::EntityPickupItemEvent;
use sunrise_plugin_sdk::events::inventory::{
    CraftItemEvent, FurnaceSmeltEvent, InventoryClickEvent, InventoryMoveItemEvent,
};
use sunrise_plugin_sdk::events::player::{PlayerDropItemEvent, PlayerInteractEvent};
use sunrise_plugin_sdk::identity::PlayerId;
use sunrise_plugin_sdk::manager::{Plugin, PluginContext};
use sunrise_plugin_sdk::permission::PermissionProvider;
use sunrise_plugin_sdk::plugin::{ApiVersion, CommandResult, PluginMeta};
use sunrise_plugin_sdk::server::ServerContext;

pub const PLUGIN_NAME: &str = "sunrise-banitem";
pub const COMMAND_NAME: &str = "banitem";
pub const COMMAND_ALIAS: &str = "bi";
pub const ADMIN_PERMISSION: &str = "sunrise.banitem.admin";
pub const BYPASS_PERMISSION: &str = "sunrise.banitem.bypass";
pub const RULES_FILE: &str = "banitem.json";
const RULES_VERSION: u32 = 1;
const DEFAULT_REASON: &str = "Banned by server";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BanAction {
    Use,
    Place,
    Break,
    Craft,
    Pickup,
    Drop,
    All,
}

impl BanAction {
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        match token.trim().to_ascii_lowercase().as_str() {
            "use" => Some(Self::Use),
            "place" => Some(Self::Place),
            "break" => Some(Self::Break),
            "craft" => Some(Self::Craft),
            "pickup" => Some(Self::Pickup),
            "drop" => Some(Self::Drop),
            "all" | "*" => Some(Self::All),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Use => "use",
            Self::Place => "place",
            Self::Break => "break",
            Self::Craft => "craft",
            Self::Pickup => "pickup",
            Self::Drop => "drop",
            Self::All => "all",
        }
    }
}

impl fmt::Display for BanAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

pub fn parse_action_set(token: &str) -> Result<BTreeSet<BanAction>, String> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return Err("action list must not be empty".to_owned());
    }
    let mut actions = BTreeSet::new();
    for part in trimmed.split(',') {
        let action = BanAction::parse(part).ok_or_else(|| {
            format!(
                "unknown ban action '{}' (expected use, place, break, craft, pickup, drop, or all)",
                part.trim()
            )
        })?;
        if action == BanAction::All {
            actions.clear();
            actions.insert(BanAction::All);
            return Ok(actions);
        }
        actions.insert(action);
    }
    Ok(actions)
}

#[must_use]
pub fn format_actions(actions: &BTreeSet<BanAction>) -> String {
    if actions.is_empty() || actions.contains(&BanAction::All) {
        return "all".to_owned();
    }
    actions
        .iter()
        .map(|action| action.as_str())
        .collect::<Vec<_>>()
        .join(",")
}

/// Validates and normalizes a ban pattern: an exact `namespace:path` or `namespace:*` wildcard.
pub fn validate_pattern(pattern: &str) -> Result<String, String> {
    let normalized = pattern.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return Err("pattern must not be empty".to_owned());
    }
    let Some((namespace, path)) = normalized.split_once(':') else {
        return Err(format!(
            "pattern '{pattern}' must be namespaced like 'modid:item' or 'modid:*'"
        ));
    };
    if namespace.is_empty() || path.is_empty() {
        return Err(format!(
            "pattern '{pattern}' must have a non-empty namespace and path"
        ));
    }
    if path.contains(':') {
        return Err(format!(
            "pattern '{pattern}' must contain exactly one ':' separator"
        ));
    }
    if !namespace
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
    {
        return Err(format!(
            "pattern '{pattern}' has an invalid namespace; use [a-z0-9_.-]"
        ));
    }
    if path == "*" {
        return Ok(normalized);
    }
    if path.contains('*') {
        return Err(format!(
            "pattern '{pattern}': wildcard is only supported as '<namespace>:*'"
        ));
    }
    if !path
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | '/'))
    {
        return Err(format!(
            "pattern '{pattern}' has an invalid path; use [a-z0-9_.-/]"
        ));
    }
    Ok(normalized)
}

#[must_use]
pub fn normalize_item_ref(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.contains(':') {
        trimmed
    } else {
        format!("minecraft:{trimmed}")
    }
}

#[must_use]
fn pattern_matches_normalized(pattern: &str, normalized_item: &str) -> bool {
    if let Some(namespace) = pattern.strip_suffix(":*") {
        normalized_item
            .strip_prefix(namespace)
            .is_some_and(|rest| rest.starts_with(':'))
    } else {
        normalized_item == pattern
    }
}

fn default_reason() -> String {
    DEFAULT_REASON.to_owned()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BanRule {
    pub pattern: String,
    pub actions: BTreeSet<BanAction>,
    #[serde(default)]
    pub worlds: Option<Vec<String>>,
    #[serde(default = "default_reason")]
    pub reason: String,
}

impl BanRule {
    pub fn new(
        pattern: &str,
        actions: BTreeSet<BanAction>,
        reason: impl Into<String>,
    ) -> Result<Self, String> {
        let pattern = validate_pattern(pattern)?;
        let mut actions = actions;
        if actions.is_empty() {
            actions.insert(BanAction::All);
        }
        if actions.contains(&BanAction::All) {
            actions.clear();
            actions.insert(BanAction::All);
        }
        let reason = reason.into();
        let reason = if reason.trim().is_empty() {
            DEFAULT_REASON.to_owned()
        } else {
            reason.trim().to_owned()
        };
        Ok(Self {
            pattern,
            actions,
            worlds: None,
            reason,
        })
    }

    #[must_use]
    pub fn with_worlds(mut self, worlds: Option<Vec<String>>) -> Self {
        self.worlds = normalize_worlds(worlds);
        self
    }

    pub fn normalized(mut self) -> Result<Self, String> {
        self.pattern = validate_pattern(&self.pattern)?;
        if self.actions.is_empty() {
            self.actions.insert(BanAction::All);
        }
        if self.actions.contains(&BanAction::All) {
            self.actions.clear();
            self.actions.insert(BanAction::All);
        }
        self.worlds = normalize_worlds(self.worlds);
        if self.reason.trim().is_empty() {
            self.reason = DEFAULT_REASON.to_owned();
        }
        Ok(self)
    }

    #[must_use]
    pub fn matches(&self, item_id: &str, action: Option<BanAction>, world: Option<&str>) -> bool {
        let item = normalize_item_ref(item_id);
        let pattern = self.pattern.trim().to_ascii_lowercase();
        self.matches_impl(&pattern, &item, action, world)
    }

    #[must_use]
    fn matches_normalized(
        &self,
        normalized_item: &str,
        action: Option<BanAction>,
        world: Option<&str>,
    ) -> bool {
        self.matches_impl(&self.pattern, normalized_item, action, world)
    }

    #[must_use]
    fn matches_impl(
        &self,
        pattern: &str,
        item: &str,
        action: Option<BanAction>,
        world: Option<&str>,
    ) -> bool {
        if !pattern_matches_normalized(pattern, item) {
            return false;
        }
        let action_ok = match action {
            None | Some(BanAction::All) => true,
            Some(act) => {
                self.actions.is_empty()
                    || self.actions.contains(&BanAction::All)
                    || self.actions.contains(&act)
            }
        };
        if !action_ok {
            return false;
        }
        match &self.worlds {
            None => true,
            Some(list) if list.is_empty() => true,
            // World-less events cannot prove a rule applies to a specific world.
            Some(list) => {
                world.is_some_and(|w| list.iter().any(|entry| entry.eq_ignore_ascii_case(w)))
            }
        }
    }
}

fn normalize_worlds(worlds: Option<Vec<String>>) -> Option<Vec<String>> {
    let list: Vec<String> = worlds?
        .into_iter()
        .map(|world| world.trim().to_ascii_lowercase())
        .filter(|world| !world.is_empty())
        .collect();
    if list.is_empty() { None } else { Some(list) }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedRules {
    version: u32,
    rules: Vec<BanRule>,
}

#[derive(Debug, Default)]
struct BanState {
    rules: BTreeMap<String, BanRule>,
    dirty: bool,
    revision: u64,
}

pub struct BanItemService {
    state: Mutex<BanState>,
}

impl BanItemService {
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Mutex::new(BanState::default()),
        }
    }

    fn lock_state(&self) -> MutexGuard<'_, BanState> {
        match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    pub fn load_from(&self, contents: Option<&str>) -> SdkResult<()> {
        let mut rules = BTreeMap::new();
        if let Some(raw) = contents {
            let mut persisted: PersistedRules = serde_json::from_str(raw).map_err(|err| {
                SdkError::ConfigError(format!("failed to parse {RULES_FILE}: {err}"))
            })?;
            if persisted.version != RULES_VERSION {
                return Err(SdkError::ConfigError(format!(
                    "unsupported {RULES_FILE} version {} (expected {RULES_VERSION})",
                    persisted.version
                )));
            }
            for rule in persisted.rules.drain(..) {
                let rule = rule.normalized().map_err(SdkError::ConfigError)?;
                rules.insert(rule.pattern.clone(), rule);
            }
        }
        let mut state = self.lock_state();
        state.rules = rules;
        state.dirty = false;
        state.revision = state.revision.wrapping_add(1);
        Ok(())
    }

    pub fn persist(&self, store: &dyn ConfigStore) -> SdkResult<()> {
        let (payload, revision) = {
            let state = self.lock_state();
            if !state.dirty {
                return Ok(());
            }
            let persisted = PersistedRules {
                version: RULES_VERSION,
                rules: state.rules.values().cloned().collect(),
            };
            let payload = serde_json::to_string_pretty(&persisted).map_err(|err| {
                SdkError::ConfigError(format!("failed to serialize ban rules: {err}"))
            })?;
            (payload, state.revision)
        };
        store.save_raw(RULES_FILE, &payload)?;
        let mut state = self.lock_state();
        if state.revision == revision {
            state.dirty = false;
        }
        Ok(())
    }

    #[must_use]
    pub fn is_dirty(&self) -> bool {
        self.lock_state().dirty
    }

    fn normalized_rule(rule: BanRule) -> BanRule {
        match rule.clone().normalized() {
            Ok(normalized) => normalized,
            Err(_) => rule,
        }
    }

    #[must_use]
    pub fn add_rule(&self, rule: BanRule) -> Option<BanRule> {
        let rule = Self::normalized_rule(rule);
        let key = rule.pattern.clone();
        let mut state = self.lock_state();
        state.dirty = true;
        state.revision = state.revision.wrapping_add(1);
        state.rules.insert(key, rule)
    }

    pub fn add_rule_persisted(
        &self,
        rule: BanRule,
        store: &dyn ConfigStore,
    ) -> SdkResult<Option<BanRule>> {
        let rule = Self::normalized_rule(rule);
        let key = rule.pattern.clone();
        let (previous, was_dirty) = {
            let mut state = self.lock_state();
            let was_dirty = state.dirty;
            let previous = state.rules.insert(key.clone(), rule);
            state.dirty = true;
            state.revision = state.revision.wrapping_add(1);
            (previous, was_dirty)
        };
        match self.persist(store) {
            Ok(()) => Ok(previous),
            Err(err) => {
                let mut state = self.lock_state();
                match previous {
                    Some(previous) => {
                        state.rules.insert(key, previous);
                    }
                    None => {
                        state.rules.remove(&key);
                    }
                }
                state.dirty = was_dirty;
                state.revision = state.revision.wrapping_add(1);
                Err(err)
            }
        }
    }

    #[must_use]
    pub fn remove_rule(&self, pattern: &str) -> Option<BanRule> {
        let key = pattern.trim().to_ascii_lowercase();
        let mut state = self.lock_state();
        let removed = state.rules.remove(&key);
        if removed.is_some() {
            state.dirty = true;
            state.revision = state.revision.wrapping_add(1);
        }
        removed
    }

    pub fn remove_rule_persisted(
        &self,
        pattern: &str,
        store: &dyn ConfigStore,
    ) -> SdkResult<Option<BanRule>> {
        let key = pattern.trim().to_ascii_lowercase();
        let (removed, was_dirty) = {
            let mut state = self.lock_state();
            let was_dirty = state.dirty;
            let removed = state.rules.remove(&key);
            if removed.is_some() {
                state.dirty = true;
                state.revision = state.revision.wrapping_add(1);
            }
            (removed, was_dirty)
        };
        let Some(removed) = removed else {
            return Ok(None);
        };
        match self.persist(store) {
            Ok(()) => Ok(Some(removed)),
            Err(err) => {
                let mut state = self.lock_state();
                state.rules.insert(key, removed);
                state.dirty = was_dirty;
                state.revision = state.revision.wrapping_add(1);
                Err(err)
            }
        }
    }

    #[must_use]
    pub fn list_rules(&self) -> Vec<BanRule> {
        let state = self.lock_state();
        state.rules.values().cloned().collect()
    }

    #[must_use]
    pub fn find_match(
        &self,
        item_id: &str,
        action: Option<BanAction>,
        world: Option<&str>,
    ) -> Option<BanRule> {
        let item = normalize_item_ref(item_id);
        let state = self.lock_state();
        if let Some(rule) = state.rules.get(&item)
            && rule.matches_normalized(&item, action, world)
        {
            return Some(rule.clone());
        }
        let mut found: Option<BanRule> = None;
        for rule in state.rules.values() {
            if rule.pattern.ends_with(":*") && rule.matches_normalized(&item, action, world) {
                found = Some(rule.clone());
                break;
            }
        }
        found
    }
}

impl Default for BanItemService {
    fn default() -> Self {
        Self::new()
    }
}

#[must_use]
pub fn bypass_node(pattern: &str) -> String {
    format!("{BYPASS_PERMISSION}.{pattern}")
}

#[must_use]
pub fn player_bypasses(perms: &dyn PermissionProvider, player: PlayerId, pattern: &str) -> bool {
    perms.has_permission(player, BYPASS_PERMISSION)
        || perms.has_permission(player, &bypass_node(pattern))
}

#[must_use]
pub fn blocks_action(
    service: &BanItemService,
    perms: &dyn PermissionProvider,
    player: PlayerId,
    item_id: &str,
    action: BanAction,
    world: Option<&str>,
) -> bool {
    let Some(rule) = service.find_match(item_id, Some(action), world) else {
        return false;
    };
    !player_bypasses(perms, player, &rule.pattern)
}

#[must_use]
fn blocks_any_action(
    service: &BanItemService,
    perms: &dyn PermissionProvider,
    player: PlayerId,
    item_id: &str,
    world: Option<&str>,
) -> bool {
    let Some(rule) = service.find_match(item_id, None, world) else {
        return false;
    };
    !player_bypasses(perms, player, &rule.pattern)
}

#[must_use]
pub fn plugin_meta() -> PluginMeta {
    PluginMeta::new(PLUGIN_NAME, env!("CARGO_PKG_VERSION")).with_api_version(ApiVersion::new(8, 0))
}

pub struct SunriseBanitemPlugin {
    meta: PluginMeta,
    service: Arc<BanItemService>,
}

impl SunriseBanitemPlugin {
    #[must_use]
    pub fn new() -> Self {
        Self {
            meta: plugin_meta(),
            service: Arc::new(BanItemService::new()),
        }
    }

    #[must_use]
    pub fn service(&self) -> Arc<BanItemService> {
        Arc::clone(&self.service)
    }
}

impl Default for SunriseBanitemPlugin {
    fn default() -> Self {
        Self::new()
    }
}

fn command_help() -> String {
    [
        "Usage: /banitem <add|remove|list|check|reload> ...",
        "  /banitem add <pattern> [actions] [reason...]",
        "  /banitem remove <pattern>",
        "  /banitem list",
        "  /banitem check <item_id> [action]",
        "  /banitem reload",
    ]
    .join("\n")
}

fn format_rule(rule: &BanRule) -> String {
    let worlds = match &rule.worlds {
        Some(list) if !list.is_empty() => format!(" (worlds: {})", list.join(", ")),
        _ => String::new(),
    };
    format!(
        "{} [{}]{} - {}",
        rule.pattern,
        format_actions(&rule.actions),
        worlds,
        rule.reason
    )
}

fn run_banitem_command(
    ctx: &CommandContext<'_>,
    server: &mut dyn ServerContext,
    sink: &mut dyn MessageSink,
) -> CommandResult {
    let service = match server.services().require::<BanItemService>() {
        Ok(service) => service,
        Err(err) => return CommandResult::Error(err.to_string()),
    };
    let raw = ctx.args.join(" ");
    let tokens: Vec<&str> = raw.split_whitespace().collect();
    let Some((&subcommand, _)) = tokens.split_first() else {
        let help = command_help();
        for line in help.lines() {
            sink.send_message(line);
        }
        return CommandResult::Ok(Some(help));
    };
    match subcommand.to_ascii_lowercase().as_str() {
        "add" => {
            if tokens.len() < 2 {
                return CommandResult::Usage(
                    "/banitem add <pattern> [actions] [reason...]".to_owned(),
                );
            }
            let pattern = tokens[1];
            let mut rest = &tokens[2..];
            let actions = if let Some((first, tail)) = rest.split_first()
                && let Ok(parsed) = parse_action_set(first)
            {
                rest = tail;
                parsed
            } else {
                let mut set = BTreeSet::new();
                set.insert(BanAction::All);
                set
            };
            let reason = rest.join(" ");
            let rule = match BanRule::new(pattern, actions, reason) {
                Ok(rule) => rule,
                Err(err) => return CommandResult::Usage(format!("invalid pattern: {err}")),
            };
            let pattern = rule.pattern.clone();
            let action_label = format_actions(&rule.actions);
            let persisted = {
                let config = ScopedConfigStore::new(server.config(), PLUGIN_NAME);
                service.add_rule_persisted(rule, &config)
            };
            let replaced = match persisted {
                Ok(previous) => previous.is_some(),
                Err(err) => {
                    server
                        .logger()
                        .error(PLUGIN_NAME, &format!("failed to save ban rules: {err}"));
                    return CommandResult::Error(format!("failed to save ban rules: {err}"));
                }
            };
            let verb = if replaced { "Updated" } else { "Added" };
            let message = format!("{verb} ban rule '{pattern}' ({action_label})");
            sink.send_message(&message);
            CommandResult::Ok(Some(message))
        }
        "remove" => {
            if tokens.len() != 2 {
                return CommandResult::Usage("/banitem remove <pattern>".to_owned());
            }
            let pattern = match validate_pattern(tokens[1]) {
                Ok(pattern) => pattern,
                Err(err) => return CommandResult::Usage(format!("invalid pattern: {err}")),
            };
            let persisted = {
                let config = ScopedConfigStore::new(server.config(), PLUGIN_NAME);
                service.remove_rule_persisted(&pattern, &config)
            };
            match persisted {
                Ok(Some(_)) => {}
                Ok(None) => {
                    return CommandResult::Error(format!("no ban rule exists for '{pattern}'"));
                }
                Err(err) => {
                    server
                        .logger()
                        .error(PLUGIN_NAME, &format!("failed to save ban rules: {err}"));
                    return CommandResult::Error(format!("failed to save ban rules: {err}"));
                }
            }
            let message = format!("Removed ban rule '{pattern}'");
            sink.send_message(&message);
            CommandResult::Ok(Some(message))
        }
        "list" => {
            let rules = service.list_rules();
            if rules.is_empty() {
                let message = "No ban rules configured.".to_owned();
                sink.send_message(&message);
                return CommandResult::Ok(Some(message));
            }
            let lines: Vec<String> = rules.iter().map(format_rule).collect();
            for line in &lines {
                sink.send_message(line);
            }
            CommandResult::Ok(Some(lines.join("\n")))
        }
        "check" => {
            if tokens.len() < 2 || tokens.len() > 3 {
                return CommandResult::Usage("/banitem check <item_id> [action]".to_owned());
            }
            let item = normalize_item_ref(tokens[1]);
            let action = if let Some(token) = tokens.get(2) {
                match BanAction::parse(token) {
                    Some(action) => Some(action),
                    None => {
                        return CommandResult::Usage(format!("unknown ban action '{token}'"));
                    }
                }
            } else {
                None
            };
            let message = match service.find_match(&item, action, None) {
                Some(rule) => format!(
                    "Banned: {item} matches {} [{}] - {}",
                    rule.pattern,
                    format_actions(&rule.actions),
                    rule.reason
                ),
                None => format!("Allowed: {item} is not banned"),
            };
            sink.send_message(&message);
            CommandResult::Ok(Some(message))
        }
        "reload" => {
            let loaded = {
                let config = ScopedConfigStore::new(server.config(), PLUGIN_NAME);
                config.load_raw(RULES_FILE)
            };
            let contents = match loaded {
                Ok(contents) => contents,
                Err(err) => {
                    return CommandResult::Error(format!("failed to read ban rules: {err}"));
                }
            };
            if let Err(err) = service.load_from(contents.as_deref()) {
                return CommandResult::Error(format!("failed to load ban rules: {err}"));
            }
            let count = service.list_rules().len();
            let message = format!("Reloaded {count} ban rule(s)");
            sink.send_message(&message);
            CommandResult::Ok(Some(message))
        }
        "help" => {
            let help = command_help();
            for line in help.lines() {
                sink.send_message(line);
            }
            CommandResult::Ok(Some(help))
        }
        other => CommandResult::Usage(format!("unknown subcommand '{other}'\n{}", command_help())),
    }
}

impl Plugin for SunriseBanitemPlugin {
    fn meta(&self) -> &PluginMeta {
        &self.meta
    }

    fn on_enable(&mut self, ctx: &mut PluginContext<'_>) -> SdkResult<()> {
        let loaded = {
            let config = ctx.config();
            config.load_raw(RULES_FILE)?
        };
        self.service.load_from(loaded.as_deref())?;
        ctx.register_service(Arc::clone(&self.service))?;

        let place_service = Arc::clone(&self.service);
        ctx.subscribe_cancellable::<BlockPlaceEvent>(
            EventPriority::High,
            false,
            move |event, server| {
                if event.cancelled {
                    return;
                }
                let item = event.block.material.to_string();
                if blocks_action(
                    &place_service,
                    server.permissions(),
                    event.player,
                    &item,
                    BanAction::Place,
                    Some(event.world.as_str()),
                ) {
                    event.set_cancelled(true);
                }
            },
        );

        let break_service = Arc::clone(&self.service);
        ctx.subscribe_cancellable::<BlockBreakEvent>(
            EventPriority::High,
            false,
            move |event, server| {
                if event.cancelled {
                    return;
                }
                let item = event.block.material.to_string();
                if blocks_action(
                    &break_service,
                    server.permissions(),
                    event.player,
                    &item,
                    BanAction::Break,
                    Some(event.world.as_str()),
                ) {
                    event.set_cancelled(true);
                }
            },
        );

        let interact_service = Arc::clone(&self.service);
        ctx.subscribe_cancellable::<PlayerInteractEvent>(
            EventPriority::High,
            true,
            move |event, server| {
                if event.is_cancelled() {
                    return;
                }
                let mut blocked = false;
                if let Some(item) = &event.item {
                    let item_id = item.material.to_string();
                    if blocks_action(
                        &interact_service,
                        server.permissions(),
                        event.player,
                        &item_id,
                        BanAction::Use,
                        Some(event.world.as_str()),
                    ) {
                        blocked = true;
                    }
                }
                if !blocked && let Some(pos) = event.clicked_block {
                    let mut block_material = None;
                    server.with_world(&event.world, &mut |world| {
                        block_material = Some(world.get_block(pos).material.to_string());
                    });
                    if let Some(block_id) = block_material
                        && blocks_action(
                            &interact_service,
                            server.permissions(),
                            event.player,
                            &block_id,
                            BanAction::Use,
                            Some(event.world.as_str()),
                        )
                    {
                        blocked = true;
                    }
                }
                if blocked {
                    event.set_cancelled(true);
                }
            },
        );

        let craft_service = Arc::clone(&self.service);
        ctx.subscribe_cancellable::<CraftItemEvent>(
            EventPriority::High,
            false,
            move |event, server| {
                if event.cancelled {
                    return;
                }
                let Some(result) = &event.result else {
                    return;
                };
                let item = result.material.to_string();
                if blocks_action(
                    &craft_service,
                    server.permissions(),
                    event.player,
                    &item,
                    BanAction::Craft,
                    None,
                ) {
                    event.set_cancelled(true);
                }
            },
        );

        let drop_service = Arc::clone(&self.service);
        ctx.subscribe_cancellable::<PlayerDropItemEvent>(
            EventPriority::High,
            false,
            move |event, server| {
                if event.cancelled {
                    return;
                }
                let item = event.item.material.to_string();
                if blocks_action(
                    &drop_service,
                    server.permissions(),
                    event.player,
                    &item,
                    BanAction::Drop,
                    None,
                ) {
                    event.set_cancelled(true);
                }
            },
        );

        let pickup_service = Arc::clone(&self.service);
        ctx.subscribe_cancellable::<EntityPickupItemEvent>(
            EventPriority::High,
            false,
            move |event, server| {
                if event.cancelled {
                    return;
                }
                let Some(player) = server.player_by_entity(event.entity_id) else {
                    return;
                };
                let item = event.item.material.to_string();
                if blocks_action(
                    &pickup_service,
                    server.permissions(),
                    player,
                    &item,
                    BanAction::Pickup,
                    None,
                ) {
                    event.set_cancelled(true);
                }
            },
        );

        let click_service = Arc::clone(&self.service);
        ctx.subscribe_cancellable::<InventoryClickEvent>(
            EventPriority::High,
            false,
            move |event, server| {
                if event.cancelled {
                    return;
                }
                let blocked = event
                    .current_item
                    .iter()
                    .chain(event.cursor.iter())
                    .any(|item| {
                        blocks_any_action(
                            &click_service,
                            server.permissions(),
                            event.player,
                            &item.material.to_string(),
                            None,
                        )
                    });
                if blocked {
                    event.set_cancelled(true);
                }
            },
        );

        let move_service = Arc::clone(&self.service);
        ctx.subscribe_cancellable::<InventoryMoveItemEvent>(
            EventPriority::High,
            false,
            move |event, _server| {
                if event.cancelled {
                    return;
                }
                let item = event.item.material.to_string();
                if move_service.find_match(&item, None, None).is_some() {
                    event.set_cancelled(true);
                }
            },
        );

        let dispense_service = Arc::clone(&self.service);
        ctx.subscribe_cancellable::<BlockDispenseEvent>(
            EventPriority::High,
            false,
            move |event, _server| {
                if event.cancelled {
                    return;
                }
                let item = event.item.material.to_string();
                if dispense_service
                    .find_match(&item, None, Some(event.world.as_str()))
                    .is_some()
                {
                    event.set_cancelled(true);
                }
            },
        );

        let smelt_service = Arc::clone(&self.service);
        ctx.subscribe_cancellable::<FurnaceSmeltEvent>(
            EventPriority::High,
            false,
            move |event, _server| {
                if event.cancelled {
                    return;
                }
                let blocked = [&event.source, &event.result].iter().any(|item| {
                    smelt_service
                        .find_match(&item.material.to_string(), None, None)
                        .is_some()
                });
                if blocked {
                    event.set_cancelled(true);
                }
            },
        );

        ctx.register_command(
            CommandSpec::new(COMMAND_NAME)
                .alias(COMMAND_ALIAS)
                .permission(ADMIN_PERMISSION)
                .description("Manage the crash/dupe item and block banlist")
                .usage("/banitem <add|remove|list|check|reload> ...")
                .arg(ArgSpec::optional("arguments").with_type(ArgumentType::GreedyString)),
            Box::new(run_banitem_command),
        )?;
        ctx.logger().info(PLUGIN_NAME, "enabled");
        Ok(())
    }

    fn on_disable(&mut self, ctx: &mut PluginContext<'_>) -> SdkResult<()> {
        let result = {
            let config = ctx.config();
            self.service.persist(&config)
        };
        ctx.logger().info(PLUGIN_NAME, "disabled");
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sunrise_plugin_sdk::permission::{MapPermissionProvider, Tristate};
    use sunrise_plugin_sdk::prelude::*;

    fn actions(tokens: &str) -> BTreeSet<BanAction> {
        match parse_action_set(tokens) {
            Ok(set) => set,
            Err(err) => panic!("unexpected action error: {err}"),
        }
    }

    #[test]
    fn plugin_meta_negotiates_api_version() {
        let meta = plugin_meta();
        assert_eq!(meta.name, PLUGIN_NAME);
        assert_eq!(meta.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(meta.api_version, Some(ApiVersion::new(8, 0)));
        assert!(ApiVersion::new(8, 0).is_compatible_with(CURRENT_API_VERSION));
    }

    #[test]
    fn pattern_validation_accepts_exact_and_namespace_wildcard() {
        assert_eq!(
            validate_pattern("GregTech:HV_Macerator"),
            Ok("gregtech:hv_macerator".to_owned())
        );
        assert_eq!(validate_pattern("gregtech:*"), Ok("gregtech:*".to_owned()));
        assert!(validate_pattern("stone").is_err());
        assert!(validate_pattern("gregtech:mace*").is_err());
        assert!(validate_pattern(":item").is_err());
        assert!(validate_pattern("mod:").is_err());
        assert!(validate_pattern("a:b:c").is_err());
    }

    #[test]
    fn action_set_parsing_and_formatting_round_trip() {
        assert_eq!(format_actions(&actions("place")), "place");
        let combo = actions("drop,place,use");
        assert_eq!(format_actions(&combo), "use,place,drop");
        assert_eq!(format_actions(&actions("use,all,drop")), "all");
        assert!(parse_action_set("").is_err());
        assert!(parse_action_set("explode").is_err());
    }

    #[test]
    fn rule_matches_exact_wildcard_actions_and_worlds() {
        let exact = match BanRule::new("gregtech:hv_macerator", actions("place,break"), "lag") {
            Ok(rule) => rule,
            Err(err) => panic!("valid rule rejected: {err}"),
        };
        assert!(exact.matches("gregtech:hv_macerator", Some(BanAction::Place), None));
        assert!(exact.matches("GregTech:HV_Macerator", None, None));
        assert!(!exact.matches("gregtech:hv_macerator", Some(BanAction::Craft), None));
        assert!(!exact.matches("gregtech:lv_macerator", Some(BanAction::Place), None));

        let wildcard = match BanRule::new("gregtech:*", actions("pickup"), "dupe") {
            Ok(rule) => rule.with_worlds(Some(vec!["Overworld".to_owned()])),
            Err(err) => panic!("valid wildcard rejected: {err}"),
        };
        assert!(wildcard.matches(
            "gregtech:hv_macerator",
            Some(BanAction::Pickup),
            Some("overworld")
        ));
        assert!(!wildcard.matches("gregtech:hv_macerator", Some(BanAction::Pickup), None));
        assert!(!wildcard.matches(
            "gregtech:hv_macerator",
            Some(BanAction::Pickup),
            Some("nether")
        ));
        assert!(!wildcard.matches("bettermod:item", Some(BanAction::Pickup), Some("overworld")));
    }

    #[test]
    fn bypass_checks_global_and_per_pattern_nodes() {
        let player = PlayerId::new(7);
        let mut perms = MapPermissionProvider::new();
        assert!(!player_bypasses(&perms, player, "gregtech:hv_macerator"));
        perms.set(
            player,
            "sunrise.banitem.bypass.gregtech:hv_macerator",
            Tristate::True,
        );
        assert!(player_bypasses(&perms, player, "gregtech:hv_macerator"));
        assert!(!player_bypasses(&perms, player, "gregtech:lv_macerator"));

        let global = PlayerId::new(8);
        perms.set(global, BYPASS_PERMISSION, Tristate::True);
        assert!(player_bypasses(&perms, global, "gregtech:*"));
    }

    #[test]
    fn service_prefers_exact_rule_and_tracks_dirty_state() {
        let service = BanItemService::new();
        let wildcard = match BanRule::new("gregtech:*", actions("all"), "wild") {
            Ok(rule) => rule,
            Err(err) => panic!("valid rule rejected: {err}"),
        };
        let exact = match BanRule::new("gregtech:hv_macerator", actions("place"), "exact") {
            Ok(rule) => rule,
            Err(err) => panic!("valid rule rejected: {err}"),
        };
        assert!(service.add_rule(wildcard).is_none());
        assert!(service.add_rule(exact).is_none());
        assert!(service.is_dirty());
        let found = service.find_match("gregtech:hv_macerator", Some(BanAction::Place), None);
        assert_eq!(found.map(|rule| rule.reason), Some("exact".to_owned()));
        let found_break = service.find_match("gregtech:hv_macerator", Some(BanAction::Break), None);
        assert_eq!(found_break.map(|rule| rule.reason), Some("wild".to_owned()));
        assert!(service.remove_rule("gregtech:hv_macerator").is_some());
        assert!(service.remove_rule("gregtech:hv_macerator").is_none());
    }

    #[test]
    fn load_from_round_trips_persisted_payload() {
        let service = BanItemService::new();
        let rule = match BanRule::new("gregtech:*", actions("craft"), "dupe") {
            Ok(rule) => rule,
            Err(err) => panic!("valid rule rejected: {err}"),
        };
        let _ = service.add_rule(rule);
        let persisted = PersistedRules {
            version: RULES_VERSION,
            rules: service.list_rules(),
        };
        let payload = match serde_json::to_string(&persisted) {
            Ok(payload) => payload,
            Err(err) => panic!("serialize failed: {err}"),
        };
        let restored = BanItemService::new();
        assert!(restored.load_from(Some(&payload)).is_ok());
        assert_eq!(restored.list_rules(), service.list_rules());
        assert!(!restored.is_dirty());
        assert!(restored.load_from(Some("not json")).is_err());
    }

    struct FailingStore;

    impl ConfigStore for FailingStore {
        fn load_raw(&self, _path: &str) -> SdkResult<Option<String>> {
            Ok(None)
        }

        fn save_raw(&self, _path: &str, _contents: &str) -> SdkResult<()> {
            Err(SdkError::ConfigError("disk full".to_owned()))
        }

        fn exists(&self, _path: &str) -> bool {
            false
        }

        fn delete(&self, _path: &str) -> SdkResult<bool> {
            Ok(false)
        }
    }

    #[test]
    fn persist_failure_rolls_back_add_and_remove() {
        let store = FailingStore;
        let service = BanItemService::new();
        let original = match BanRule::new("gregtech:hv_macerator", actions("place"), "v1") {
            Ok(rule) => rule,
            Err(err) => panic!("valid rule rejected: {err}"),
        };
        assert!(
            service
                .add_rule_persisted(original.clone(), &store)
                .is_err()
        );
        assert!(service.list_rules().is_empty());
        assert!(!service.is_dirty());

        let seeded = BanItemService::new();
        let _ = seeded.add_rule(original.clone());
        assert!(seeded.is_dirty());
        // A successful persist clears dirty; rollback must restore the prior dirty state.
        let replacement = match BanRule::new("gregtech:hv_macerator", actions("break"), "v2") {
            Ok(rule) => rule,
            Err(err) => panic!("valid rule rejected: {err}"),
        };
        let plain_store = sunrise_plugin_sdk::config::MemoryConfigStore::new();
        assert!(seeded.add_rule_persisted(replacement, &plain_store).is_ok());
        assert_eq!(
            seeded.list_rules(),
            vec![
                match BanRule::new("gregtech:hv_macerator", actions("break"), "v2") {
                    Ok(rule) => rule,
                    Err(err) => panic!("valid rule rejected: {err}"),
                }
            ]
        );
        assert!(!seeded.is_dirty());

        let failed_add = match BanRule::new("gregtech:hv_macerator", actions("drop"), "v3") {
            Ok(rule) => rule,
            Err(err) => panic!("valid rule rejected: {err}"),
        };
        assert!(seeded.add_rule_persisted(failed_add, &store).is_err());
        assert_eq!(
            seeded.list_rules(),
            vec![
                match BanRule::new("gregtech:hv_macerator", actions("break"), "v2") {
                    Ok(rule) => rule,
                    Err(err) => panic!("valid rule rejected: {err}"),
                }
            ]
        );
        assert!(!seeded.is_dirty());

        assert!(
            seeded
                .remove_rule_persisted("gregtech:hv_macerator", &store)
                .is_err()
        );
        assert_eq!(seeded.list_rules().len(), 1);
        assert_eq!(seeded.list_rules()[0].reason, "v2");
        assert!(!seeded.is_dirty());
    }

    #[test]
    fn enable_and_disable_round_trip() {
        let mut host = LiveServerHost::new();
        let mut manager = PluginManager::new();
        assert!(
            manager
                .register(Box::new(SunriseBanitemPlugin::new()))
                .is_ok()
        );
        assert!(manager.enable_plugin(PLUGIN_NAME, &mut host).is_ok());
        assert_eq!(manager.state(PLUGIN_NAME), Some(&PluginState::Enabled));
        assert!(manager.disable_plugin(PLUGIN_NAME, &mut host).is_ok());
        assert_eq!(manager.state(PLUGIN_NAME), Some(&PluginState::Disabled));
    }
}
