import dataclasses

from terasploit.console.helpers import target_details, to_path
from terasploit.encoder.factory import EncoderFactory
from terasploit.module.encoder import Encoder
from terasploit.options.storage import (
    DRIVER_ADVANCED_OPTIONS,
    OPTION_REGISTRY,
    PAYLOAD_ADVANCED_OPTIONS,
    PAYLOAD_EVASION_OPTIONS,
    POST_MODULE_OPTIONS,
    REVERSE_TCP_ADVANCED_OPTIONS,
    STAGER_ADVANCED_OPTIONS,
    Option,
)
from terasploit.payload.registry import get_wrapped_payload_path, is_adapter
from terasploit.payload.validator import payload_validate
from terasploit.ui import tables as tbl
from terasploit.ui.printf import (
    RED,
    RESET,
    debug,
    error,
    info,
    print_line,
    set_timestamp,
    set_verbose,
    success,
    warning,
)
from terasploit.utils.exception import ModuleInitializationError


def _resolve_keys(keys):
    """Resolve a module's option key list into a list of Option objects."""
    resolved = []
    for key in keys:
        if isinstance(key, Option):
            OPTION_REGISTRY.setdefault(key.key, key)
            resolved.append(key)
            continue
        if isinstance(key, str):
            name, overrides = key, None
        elif isinstance(key, tuple) and len(key) == 2 and isinstance(key[0], str) and isinstance(key[1], dict):
            name, overrides = key
        else:
            warning(f"Unexpected item in OPTIONS list: {key!r} ({type(key).__name__}) - skipping.")
            continue

        opt = OPTION_REGISTRY.get(name.upper())
        if opt is None:
            warning(f"Option key {name!r} not found in OPTION_REGISTRY - skipping.")
            continue
        if overrides is None:
            resolved.append(opt)
            continue
        try:
            resolved.append(dataclasses.replace(opt, **overrides))
        except TypeError as exc:
            warning(f"Invalid override for {name!r} - skipping. ({exc})")

    return resolved


class ConsoleLoader:
    """Load modules, payloads, encoders, and console options."""

    def __init__(self, console) -> None:
        self.console = console

    def resolve_module_name(self, args):
        """Validate *args* and resolve a raw module name to a canonical dotted path."""
        if not args:
            warning("Usage: use <module_name|module_id>")
            module_name = None
        else:
            raw = args[0].replace("/", ".")
            if raw.isascii() and raw.isdecimal():
                record = self.console.module_registry.get_registered_module_by_id(int(raw))
                module_name = record["fullname"] if record else None
                if record is None:
                    error(f"Module ID {raw!r} not found.")
            elif raw.startswith("encoder."):
                module_name = "__encoder__"
            elif self.console.modules.resolve_module_path(raw) is not None:
                module_name = raw
            else:
                matches = self.console.modules.search_module_index(raw)
                if not matches:
                    error(f"Module not found: {args[0]!r}")
                    module_name = None
                elif len(matches) > 1:
                    info(f"Ambiguous - {len(matches)} modules match {args[0]!r}:")
                    tbl.modules_table(matches)
                    print_line("\n")
                    module_name = None
                else:
                    module_name = matches[0]

        return module_name

    def apply_framework_option(self, name: str, value) -> None:
        """Apply the immediate side effect of a framework option change."""
        val_lower = str(value).lower().strip()
        truthy = val_lower in ("true", "yes", "1", "on")

        handlers = {
            "VERBOSE": lambda: self._handle_verbose(truthy),
            "TIMESTAMP_OUTPUT": lambda: self._handle_timestamp(truthy),
            "MAX_THREADS": lambda: self._handle_max_threads(value),
            "SESSION_TIMEOUT": lambda: self._handle_session_timeout(value),
            "WORKSPACE": lambda: self._handle_workspace(value),
        }

        if name in ("PROMPT", "PROMPT_CHAR"):
            debug(f"Prompt updated: {name} = {value!r}")
        elif name in handlers:
            handlers[name]()

    def cmd_use(self, args):
        """Load a module into the active module slot."""
        resolved = self.resolve_module_name(args)
        if resolved is None:
            return
        if resolved == "__encoder__":
            self._load_encoder(args[0])
            return
        if resolved.startswith("encoder."):
            self._load_encoder(resolved)
            return
        if resolved.startswith("payload"):
            self._load_payload(resolved, silent=False)
            return

        cls = self._import_module_class(resolved)
        if cls is None:
            return

        obj = self._instantiate_and_allocate_storage(resolved, cls, args)
        if obj is None:
            return

        self._register_standard_module_scopes(resolved, obj)
        self._apply_module_defaults(resolved, obj)

    def _import_module_class(self, resolved: str):
        """Loads the raw file module structure and extracts the TerasploitModule class."""
        mod = self.console.modules.import_module_object(resolved)
        if mod is None:
            error(f"Failed to load module file: {resolved!r}")
            return None

        cls = getattr(mod, "TerasploitModule", None)
        if cls is None:
            error(f"Module {resolved!r} does not define a TerasploitModule class.")
            return None

        return cls

    def _instantiate_and_allocate_storage(self, resolved: str, cls: type, args: list):
        """Instantiates the module object securely and balances active slot context storage."""
        try:
            obj = cls()
        except ModuleInitializationError as exc:
            error(f"Module initialisation error: {exc}")
            return None
        if self.console.module_storage.module() is not None:
            # Clear existing module first before setting the new one to avoid options duplicates
            self.cmd_back(args)

        self.console.module_storage.set_module(resolved, obj)
        debug(f"using module: {to_path(resolved)}")
        return obj

    def _register_standard_module_scopes(self, resolved: str, obj) -> None:
        """Reset and repopulate the module, advanced and evasion scopes."""
        self.console.datastore.clear_scope("module")
        if obj.OPTIONS:
            self.console.datastore.register("module", _resolve_keys(obj.OPTIONS))
        if resolved.startswith("post"):
            # Post modules expose SESSION in "show options" and in missing_required.
            self.console.datastore.register("module", POST_MODULE_OPTIONS)

        self.console.datastore.clear_scope("module_advanced")
        if resolved.startswith("exploit"):
            self.console.datastore.register("module_advanced", DRIVER_ADVANCED_OPTIONS)
        if obj.ADVANCED_OPTIONS:
            self.console.datastore.register("module_advanced", _resolve_keys(obj.ADVANCED_OPTIONS))

        self.console.datastore.clear_scope("module_evasion")
        if obj.EVASION_OPTIONS:
            self.console.datastore.register("module_evasion", _resolve_keys(obj.EVASION_OPTIONS))

    def _apply_module_defaults(self, resolved: str, obj) -> None:
        """Applies default target/mode selection and auto-loads a payload."""
        if resolved.startswith("exploit") and obj.TARGET:
            try:
                _, target_name, target_payload = target_details(obj.TARGET[0])
            except ValueError as exc:
                error(str(exc))
                return
            self.console.datastore.set_value("TARGET", target_name, "module")
            if target_payload:
                self._load_payload(target_payload, silent=True)
        if resolved.startswith("auxiliary"):
            self.console.datastore.set_value("AUXILIARY_MODE", obj.AUXILIARY_MODE[0][1], "module")

        default_payload = getattr(obj, "DEFAULT_PAYLOAD", None)
        if default_payload and not self.console.module_storage.has_payload():
            info(f"Auto-loading default payload: {default_payload}")
            self._load_payload(default_payload, silent=True)

    def cmd_back(self, _):
        """Unload the active module and return to the root prompt."""
        module = self.console.module_storage.module()
        if module and hasattr(module, "name"):
            self.console.module_storage.clear_module()
            self.console.module_storage.clear_payload()
            self.console.module_storage.clear_encoder()

            for scope in (
                "module",
                "module_advanced",
                "module_evasion",
                "payload",
                "payload_advanced",
                "payload_evasion",
                "encoder",
            ):
                self.console.datastore.clear_scope(scope)

            info(f"Unloaded: {to_path(module.name)}")

        if not self.console.module_storage.has_module():
            warning("No module is currently loaded.")

    def cmd_set(self, args):
        """Assign a value to an option in the active datastore."""
        if len(args) < 2:
            warning("Usage: set <option> <value>")
            return

        name = args[0].upper()
        value = " ".join(args[1:])
        delegated = {
            "PAYLOAD": self._load_payload,
            "ENCODER": self._load_encoder,
            "TARGET": self._set_target,
            "MODE": self._set_auxiliary_mode,
        }

        delegate = delegated.get(name)
        if delegate is not None:
            delegate(value)
            return

        self._set_generic(name, value)

    def _set_generic(self, name, value):
        """Write *name* / *value* to the appropriate scope and report the result."""
        if not self.console.module_storage.has_module():
            result = self.console.datastore.validate(name, value, scope="framework")
            if not result.ok:
                warning(result.reason)
                return

            self.console.datastore.set_value(name, value, scope="framework")
            self.apply_framework_option(name, value)

            print_line(f"{name} => {value}")
            return

        result = self.console.datastore.validate(name, value)
        if result.ok:
            self.console.datastore.set_value(name, value)
            print_line(f"{name} => {value}")
            return

        warning(result.reason)

    def cmd_unset(self, args):
        """Reset a module-scope option to empty (None)."""
        if not args:
            warning("Usage: unset <option>")
            return

        name = args[0].upper()
        if self.console.datastore.set_value(name, None):
            info(f"Unset: {name}")
            return

        warning(f"Option '{name}' not found in any active scope.")

    def _handle_verbose(self, truthy: bool) -> None:
        """Configures framework-wide global execution logging verbosity."""
        set_verbose(truthy)
        info(f"Verbose output {'enabled' if truthy else 'disabled'}.")

    def _handle_timestamp(self, truthy: bool) -> None:
        """Configures stdout log decoration with date/time prefixes."""
        set_timestamp(truthy)
        info(f"Timestamp output {'enabled' if truthy else 'disabled'}.")

    def _handle_max_threads(self, value) -> None:
        """Dynamically expands or cuts operational execution worker pool queues."""
        try:
            new_max = int(value)
            if new_max < 1:
                raise ValueError("must be >= 1")

            self.console.thread_handler.set_max_threads(new_max)
            info(f"Thread pool resized to {new_max} worker(s).")
        except (ValueError, TypeError) as exc:
            warning(f"MAX_THREADS must be a positive integer: {exc}")

    def _handle_session_timeout(self, value) -> None:
        """Alters downstream shell collection activity keep-alive timers."""
        try:
            seconds = float(value)
            if seconds < 0:
                raise ValueError("must be >= 0")

            state = "disabled" if seconds == 0 else f"set to {seconds}s"
            info(f"Session idle timeout {state}.")
        except ValueError, TypeError:
            warning(f"SESSION_TIMEOUT must be a number, got: {value!r}")

    def _handle_workspace(self, value) -> None:
        """Tracks the operational targets output file organizational paths."""
        if value:
            info(f"Workspace set to '{str(value).strip()}'. Session files will be saved under session/{str(value).strip()}/.")
            return

        info("Workspace cleared - session files will be saved to session/.")

    def _load_payload(self, raw, silent=False):
        """Load a payload module and register its options into the datastore."""
        name = raw.replace("/", ".")
        name = self._resolve_payload_name(name, raw)
        if name is None:
            return False

        mod = self.console.modules.import_module_object(name)
        if mod is None:
            error(f"Failed to load payload file: {name!r}")
            return False

        cls = getattr(mod, "TerasploitModule", None)
        if cls is None:
            error(f"Payload {name!r} does not define a TerasploitModule class.")
            return False

        obj = cls()
        try:
            wrapped_chain = self._resolve_wrapped_payloads(obj)
        except (ImportError, AttributeError, ValueError) as exc:
            error(f"Failed to resolve adapter payload: {exc}")
            return False

        module_entry = self.console.module_storage.module()
        if module_entry is not None:
            result = payload_validate(module_entry.module, obj)
            if not result.compatible:
                error(f"Payload {to_path(name)} is incompatible with {to_path(module_entry.name)}:")
                for reason in result.reasons:
                    print_line(f"   {RED}[-]{RESET} {reason}")
                return False

        self._payload_options(name, obj, wrapped_chain)
        if not silent:
            print_line(f"PAYLOAD => {to_path(name)}")

        return True

    def _resolve_payload_name(self, name, raw):
        """Resolve a payload name against the module index."""
        if self.console.modules.resolve_module_path(name) is not None:
            return name

        matches = self.console.modules.search_module_index(name)
        if len(matches) == 1:
            return matches[0]
        if matches:
            warning(f"Ambiguous payload - {len(matches)} match(es):")
            for match in matches[:8]:
                print_line(f"   {to_path(match)}")
        else:
            error(f"Payload not found: {raw!r}")

        return None

    def _resolve_wrapped_payloads(self, payload_obj, seen=None):
        """Load an adapter's wrapped payload chain, innermost payload first."""
        if not is_adapter(payload_obj):
            return []

        seen = set() if seen is None else seen
        path = get_wrapped_payload_path(payload_obj)
        if path.startswith("modules."):
            path = path.removeprefix("modules.")
        if not path:
            raise ValueError(f"Adapter {payload_obj.NAME!r} does not define WRAPPED_PAYLOAD_PATH.")
        if path in seen:
            raise ValueError(f"Circular adapter reference detected at {path!r}.")
        seen.add(path)

        module = self.console.modules.import_module_object(path)
        if module is None:
            raise ImportError(f"Wrapped payload module {path!r} was not found.")

        cls = getattr(module, "TerasploitModule", None)
        if cls is None:
            raise AttributeError(f"Wrapped payload {path!r} does not define TerasploitModule.")

        wrapped_obj = cls()
        nested = self._resolve_wrapped_payloads(wrapped_obj, seen)
        payload_obj.wrapped_payload_obj = wrapped_obj
        payload_obj.wrapped_payload_path = path
        return [*nested, wrapped_obj]

    @staticmethod
    def _merge_payload_options(payload_chain, attribute):
        """Merge option declarations from wrapped payloads through the adapter."""
        merged = {}
        for payload_obj in payload_chain:
            for option in _resolve_keys(getattr(payload_obj, attribute, ()) or ()):
                previous = merged.get(option.key)
                if previous is not None and previous != option:
                    warning(f"Conflicting wrapped payload option {option.key}; the outer payload definition takes precedence.")
                merged[option.key] = option
        return list(merged.values())

    def _payload_options(self, name, obj, wrapped_chain=None):
        """Register wrapped-payload and adapter options into the datastore scopes."""
        self.console.module_storage.set_payload(name, obj)

        self.console.datastore.clear_scope("payload")
        self.console.datastore.clear_scope("payload_advanced")
        self.console.datastore.clear_scope("payload_evasion")

        # Wrapped payload options are registered first; adapter declarations win
        # if both layers intentionally define the same option key.
        payload_chain = [*(wrapped_chain or []), obj]
        options = self._merge_payload_options(payload_chain, "OPTIONS")
        if options:
            self.console.datastore.register("payload", options)

        # Transport-level advanced options apply to every payload.
        self.console.datastore.register("payload_advanced", PAYLOAD_ADVANCED_OPTIONS)
        advanced = self._merge_payload_options(payload_chain, "ADVANCED_OPTIONS")
        if advanced:
            self.console.datastore.register("payload_advanced", advanced)

        handler = getattr(obj, "HANDLER", None)
        if getattr(handler, "HANDLER_TYPE", None) == "reverse":
            self.console.datastore.register(
                "payload_advanced",
                REVERSE_TCP_ADVANCED_OPTIONS,
            )
        if getattr(obj, "PAYLOAD_TYPE", None) == "stager":
            self.console.datastore.register(
                "payload_advanced",
                STAGER_ADVANCED_OPTIONS,
            )

        if any(getattr(item, "STAGE_ENCODING", False) is True for item in payload_chain):
            self.console.datastore.register(
                "payload_advanced",
                PAYLOAD_EVASION_OPTIONS,
            )

        evasion = self._merge_payload_options(payload_chain, "EVASION_OPTIONS")
        if evasion:
            self.console.datastore.register("payload_evasion", evasion)
        if any(getattr(item, "STAGE_ENCODING", False) is False and getattr(item, "EVASION_OPTIONS", ()) for item in payload_chain):
            warning("Evasion options found in payload metadata, but a payload in the wrapped chain does not support stage encoding.")

    def _load_encoder(self, raw, silent=False):
        """Load an encoder module and register its options into the datastore."""
        name = raw.replace("/", ".").strip(".")
        if not name.startswith("encoder."):
            name = "encoder." + name
        if self.console.modules.resolve_module_path(name) is None:
            matches = self.console.modules.search_module_index(name)
            if not matches:
                error(f"Encoder not found: {raw!r}")
                return
            if len(matches) > 1:
                warning(f"Ambiguous encoder - {len(matches)} match(es):")
                for match in matches[:8]:
                    print_line(f"   {to_path(match)}")
                return
            name = matches[0]

        mod = self.console.modules.import_module_object(name)
        if mod is None:
            error(f"Failed to load encoder file: {name!r}")
            return

        cls_obj = getattr(mod, "TerasploitModule", None)
        if cls_obj is None:
            error(f"Encoder {name!r} does not define a TerasploitModule class.")
            return
        if not (isinstance(cls_obj, type) and issubclass(cls_obj, Encoder)):
            error(f"Encoder {name!r}: TerasploitModule must inherit Encoder.")
            return
        try:
            obj = cls_obj()
        except ModuleInitializationError as exc:
            error(f"Encoder initialisation error: {exc}")
            return

        EncoderFactory.register(obj)
        self.console.module_storage.set_encoder(name, obj)

        # Record the active encoder name in the payload_advanced scope using
        # the public datastore API so it is visible in 'show options'.
        self.console.datastore.set_value("ENCODER", obj.NAME, scope="payload_advanced")

        # Load all options to register in datastore.
        self._encoder_options(obj)
        if not silent:
            rank_label = getattr(obj.RANK, "label", lambda: str(obj.RANK))()
            arch_str = ", ".join(obj.ARCH) if obj.ARCH else "generic"
            print_line(f"ENCODER => {to_path(name)}")

            success(f"Encoder loaded: {to_path(name)} [rank={rank_label}, arch={arch_str}]")

    def _encoder_options(self, obj):
        """Load all available options for encoder."""
        # Clear all current encoder options.
        self.console.datastore.clear_scope("encoder")
        if obj.OPTIONS:
            self.console.datastore.register(
                "encoder",
                _resolve_keys(obj.OPTIONS),
            )
        if obj.ADVANCED_OPTIONS:
            self.console.datastore.register(
                "payload_advanced",
                _resolve_keys(obj.ADVANCED_OPTIONS),
            )
        if obj.EVASION_OPTIONS:
            self.console.datastore.register(
                "payload_evasion",
                _resolve_keys(obj.EVASION_OPTIONS),
            )

    def _select_indexed_option(self, value, setup) -> None:
        """Select an item from a module's indexed option list by numeric ID."""
        attr_name, not_loaded_label, no_items_label, numeric_label, store_tuple_value, double_space_quirk = setup

        module_entry = self.console.module_storage.module()
        if module_entry is None:
            warning(f"No module loaded - cannot set {not_loaded_label}.")
            return

        items = getattr(module_entry.module, attr_name, [])
        if not items:
            warning(f"This module does not declare any {no_items_label}.")
            return

        item_id = self._parse_option_id(value, numeric_label)
        if item_id is None:
            return

        selected = self._find_indexed_option(items, item_id, attr_name, double_space_quirk)
        if selected is None:
            return
        if store_tuple_value:
            self._select_target(item_id, selected, attr_name)
            return

        self.console.datastore.set_value(attr_name, selected[1], "module")
        print_line(f"{attr_name} => {item_id}  ({selected[1]})")

    def _parse_option_id(self, value, numeric_label):
        """Parse an indexed option ID."""
        try:
            return int(value)
        except ValueError:
            error(f"{numeric_label} must be a numeric ID, got: {value!r}")
            return None

    def _find_indexed_option(self, items, item_id, attr_name, double_space_quirk):
        """Find an indexed option by ID."""
        try:
            return next(item for item in items if int(item[0]) == item_id)
        except StopIteration, TypeError, ValueError, IndexError:
            valid_ids = [item[0] for item in items]
            spacer = "  " if double_space_quirk else " "
            error(f"Invalid {attr_name} ID {item_id}.{spacer}Valid IDs: {valid_ids}")
            return None

    def _select_target(self, item_id, selected, attr_name) -> None:
        """Select a target and load its associated payload."""
        try:
            _, name, payload = target_details(selected)
        except ValueError as exc:
            error(str(exc))
            return

        if payload and not self._load_payload(payload, silent=True):
            warning(f"Target {item_id} was not selected because its payload could not be loaded.")
            return

        self.console.datastore.set_value(attr_name, name, "module")
        print_line(f"{attr_name} => {item_id}  ({name})")

        if payload:
            print_line(f"PAYLOAD => {to_path(payload.replace('/', '.'))}")

    def _set_target(self, value):
        """Select a target and load its associated payload when defined."""
        self._select_indexed_option(
            value,
            ("TARGET", "TARGET", "targets", "TARGET", True, False),
        )

    def _set_auxiliary_mode(self, value):
        """Select the active auxiliary mode by numeric ID."""
        self._select_indexed_option(
            value,
            ("AUXILIARY_MODE", "AUXILIARY MODE", "auxiliary modes", "Auxiliary Mode", False, True),
        )
