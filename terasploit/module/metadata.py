import ast
from pathlib import Path


METADATA_FIELDS = frozenset(
    {
        "NAME",
        "DESCRIPTION",
        "AUTHOR",
        "LICENSE",
        "VERSION",
        "RANK",
        "REFERENCES",
        "ARCH",
        "PLATFORM",
        "PAYLOAD_TYPE",
        "HANDLER",
        "CACHED_SIZE",
        "MAX_SIZE",
        "OPTIONS",
        "TARGET",
        "DEFAULT_PAYLOAD",
        "DISCLOSURE_DATE",
        "PRIVILEGED",
        "PRIVELEGED",
        "SESSION_TYPES",
        "AUXILIARY_MODE",
        "PAYLOAD_SPACE",
        "STAGE_PATH",
        "STAGER_CONF",
        "MAX_ITERATIONS",
        "STATUS_CODES",
        "FIXED_VERSION",
        "CMD_DEFAULT",
        "CMD",
        "NOTES",
        "DECODER",
        "OPCODES",
        "TARGET_HAL_HEAP_ADDR",
        "SHELLCODE_PAGE_ADDR",
        "PTE_ADDR",
        "EXITFUNK",
        "NTFEA_SIZE",
        "WRAPPED_PAYLOAD_PATH",
        "STAGE_BLOB",
    }
)


class _StaticResolver:
    """Resolve imported constants and inherited class attributes from source."""

    def __init__(self, project_root):
        """Initialize the resolver for a project source tree."""
        self.project_root = Path(project_root).resolve()
        self._modules = {}

    def register_source(self, path, tree):
        """Register an already parsed source tree for static resolution."""
        path = Path(path).resolve()
        self._modules[path] = self._build_module_info(path, tree)

    def _module(self, path):
        """Return cached module information, parsing the source when needed."""
        path = Path(path).resolve()
        if path not in self._modules:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            self._build_module_info(path, tree)
        return self._modules[path]

    def _build_module_info(self, path, tree):
        """Build import, class, and constant indexes for a parsed module."""
        imports = {}
        for node in tree.body:
            if isinstance(node, ast.ImportFrom):
                module_name = self._relative_module_name(
                    path,
                    node.module or "",
                    node.level,
                )
                for alias in node.names:
                    imports[alias.asname or alias.name] = (module_name, alias.name)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    bound_name = alias.asname or alias.name.split(".", 1)[0]
                    module_name = alias.name if alias.asname else bound_name
                    imports[bound_name] = (module_name, None)

        info = {
            "path": path,
            "tree": tree,
            "imports": imports,
            "classes": {node.name: node for node in tree.body if isinstance(node, ast.ClassDef)},
            "constants": self._module_constants(tree),
        }
        self._modules[path] = info
        return info

    @staticmethod
    def _module_constants(tree):
        """Collect module-level assignment expressions by variable name."""
        constants = {}
        for node in tree.body:
            if not isinstance(node, (ast.Assign, ast.AnnAssign)) or node.value is None:
                continue
            targets = node.targets if isinstance(node, ast.Assign) else (node.target,)
            constants.update((target.id, node.value) for target in targets if isinstance(target, ast.Name))
        return constants

    def _relative_module_name(self, path, module_name, level):
        """Resolve a relative import to its project-qualified module name."""
        if not level:
            return module_name

        parts = list(path.relative_to(self.project_root).with_suffix("").parts)
        parts.pop()
        keep = max(0, len(parts) - level + 1)
        return ".".join((*parts[:keep], *module_name.split(".")))

    def _module_path(self, module_name):
        """Find the source file or package initializer for a module name."""
        if not module_name:
            return None

        path = self.project_root.joinpath(*module_name.split("."))
        source = path.with_suffix(".py")
        if source.is_file():
            return source

        package = path / "__init__.py"
        return package if package.is_file() else None

    def _import_target(self, info, name):
        """Resolve an imported name to its source path and optional symbol."""
        imported = info["imports"].get(name)
        if imported is None:
            return None

        module_name, symbol = imported
        path = self._module_path(module_name)
        return (path, symbol) if path is not None else None

    def _class_from_name(self, info, name):
        """Resolve a class name defined locally or imported into a module."""
        node = info["classes"].get(name)
        if node is not None:
            return info, node

        target = self._import_target(info, name)
        if target is None:
            return None

        path, symbol = target
        if symbol is None:
            return None

        imported_info = self._module(path)
        node = imported_info["classes"].get(symbol)
        return (imported_info, node) if node is not None else None

    def _class_from_expression(self, info, expression):
        """Resolve a class reference expressed as a name or module attribute."""
        if isinstance(expression, ast.Name):
            return self._class_from_name(info, expression.id)
        if not isinstance(expression, ast.Attribute):
            return None

        parts = []
        current = expression
        while isinstance(current, ast.Attribute):
            parts.append(current.attr)
            current = current.value
        if not isinstance(current, ast.Name):
            return None

        parts.reverse()
        target = self._import_target(info, current.id)
        if target is None:
            return None

        path, symbol = target
        module_name = self._module_name_from_path(path)
        if symbol:
            module_name = f"{module_name}.{symbol}"
        if len(parts) > 1:
            module_name = f"{module_name}.{'.'.join(parts[:-1])}"

        class_name = parts[-1]
        if len(parts) == 1 and symbol is None:
            class_name = parts[0]

        resolved_path = self._module_path(module_name)
        if resolved_path is None:
            return None

        resolved_info = self._module(resolved_path)
        node = resolved_info["classes"].get(class_name)
        return (resolved_info, node) if node is not None else None

    def _module_name_from_path(self, path):
        """Convert a project source path into its dotted module name."""
        relative = Path(path).resolve().relative_to(self.project_root).with_suffix("")
        parts = list(relative.parts)
        if parts[-1] == "__init__":
            parts.pop()
        return ".".join(parts)

    def _class_mro(self, class_info, class_node, active=None):
        """Build a C3-style class order from statically resolvable base classes."""
        active = set() if active is None else active
        identity = (class_info["path"], class_node.name)
        if identity in active:
            return [(class_info, class_node)]

        active.add(identity)
        bases = [resolved for expression in class_node.bases if (resolved := self._class_from_expression(class_info, expression)) is not None]
        sequences = [self._class_mro(base_info, base_node, active.copy()) for base_info, base_node in bases]
        sequences.append(list(bases))
        merged = []

        while any(sequences):
            sequences = [sequence for sequence in sequences if sequence]
            candidate = next(
                (sequence[0] for sequence in sequences if not self._appears_in_tails(sequence[0], sequences)),
                sequences[0][0],
            )
            candidate_id = self._class_identity(candidate)
            if all(self._class_identity(item) != candidate_id for item in merged):
                merged.append(candidate)
            for sequence in sequences:
                if sequence and self._class_identity(sequence[0]) == candidate_id:
                    sequence.pop(0)

        active.discard(identity)
        return [(class_info, class_node), *merged]

    @classmethod
    def _appears_in_tails(cls, candidate, sequences):
        """Return whether a class appears after the head of any MRO sequence."""
        identity = cls._class_identity(candidate)
        return any(identity == cls._class_identity(item) for sequence in sequences for item in sequence[1:])

    @staticmethod
    def _class_identity(class_ref):
        """Return the stable identity of a resolved class reference."""
        info, node = class_ref
        return info["path"], node.name

    def _resolve_expression(self, expression, info, seen=None):
        """Resolve a literal, imported class attribute, or module constant."""
        seen = set() if seen is None else seen
        try:
            return ast.literal_eval(expression), None
        except ValueError, TypeError, SyntaxError, MemoryError, RecursionError:
            pass

        if isinstance(expression, ast.Attribute):
            owner = self._class_from_expression(info, expression.value)
            if owner is not None:
                owner_info, owner_node = owner
                member = self._class_attribute(owner_node, expression.attr)
                if member is not None:
                    value, _label = self._resolve_expression(member, owner_info, seen)
                    return value, expression.attr.lower()

        if isinstance(expression, ast.Name):
            constant = info["constants"].get(expression.id)
            if constant is not None and expression.id not in seen:
                seen.add(expression.id)
                return self._resolve_expression(constant, info, seen)

        return None, None

    @staticmethod
    def _class_attribute(node, name):
        """Return a class-level assignment expression by attribute name."""
        for item in node.body:
            if not isinstance(item, (ast.Assign, ast.AnnAssign)):
                continue
            targets = item.targets if isinstance(item, ast.Assign) else (item.target,)
            if any(isinstance(target, ast.Name) and target.id == name for target in targets):
                return item.value
        return None

    def inherited_attribute(self, filename, class_node, attribute):
        """Resolve an attribute from the first matching statically known base."""
        info = self._module(filename)
        for owner_info, owner_node in self._class_mro(info, class_node)[1:]:
            expression = self._class_attribute(owner_node, attribute)
            if expression is None:
                continue

            value, label = self._resolve_expression(expression, owner_info)
            if value is not None:
                return value, label, owner_node.name
            return None
        return None

    def resolve_rank(self, filename, expression):
        """Resolve a rank expression and derive its human-readable label."""
        info = self._module(filename)
        value, label = self._resolve_expression(expression, info)
        if value is None:
            return None
        if label is None and isinstance(value, str):
            label = value.lower()
        elif label is None and isinstance(value, int):
            label = self._encoder_rank_label(value)
        return value, label

    def _encoder_rank_label(self, value):
        """Find the enum member name matching an encoder rank value."""
        rank_path = self._module_path("libs.rank")
        if rank_path is None:
            return None

        enum_node = self._module(rank_path)["classes"].get("EncoderRank")
        if enum_node is None:
            return None

        for item in enum_node.body:
            if not isinstance(item, (ast.Assign, ast.AnnAssign)) or item.value is None:
                continue
            try:
                member_value = ast.literal_eval(item.value)
            except ValueError, TypeError, SyntaxError, MemoryError, RecursionError:
                continue
            if member_value != value:
                continue

            targets = item.targets if isinstance(item, ast.Assign) else (item.target,)
            for target in targets:
                if isinstance(target, ast.Name):
                    return target.id.lower()
        return None


class ModuleMetadataExtractor:
    """Extract module metadata and resolve static ranks without importing modules."""

    version = "3"

    def __init__(self, metadata_fields=None, project_root=None):
        """Initialize metadata fields and the static source resolver."""
        self.metadata_fields = frozenset(METADATA_FIELDS if metadata_fields is None else metadata_fields)
        self.project_root = Path(project_root or Path(__file__).resolve().parents[2])
        self.resolver = _StaticResolver(self.project_root)

    def extract_module_metadata(self, source, filename="<unknown>"):
        """Extract metadata from the module's TerasploitModule class."""
        tree = ast.parse(source, filename=filename)
        self.resolver.register_source(filename, tree)
        module_class = next(
            (node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "TerasploitModule"),
            None,
        )
        if module_class is None:
            return self._empty_metadata()

        metadata, unresolved, direct_fields = self._extract_class_metadata(
            module_class,
            filename,
        )
        self._resolve_inherited_rank(module_class, filename, metadata, direct_fields)
        return {
            "class_name": module_class.name,
            "metadata": metadata,
            "unresolved": unresolved,
        }

    @staticmethod
    def _empty_metadata():
        """Return the standard empty metadata result."""
        return {"class_name": None, "metadata": {}, "unresolved": {}}

    def _extract_class_metadata(self, module_class, filename):
        """Extract supported assignments and preserve unresolved expressions."""
        metadata = {}
        unresolved = {}
        direct_fields = set()

        for item in module_class.body:
            if not isinstance(item, (ast.Assign, ast.AnnAssign)) or item.value is None:
                continue
            targets = item.targets if isinstance(item, ast.Assign) else (item.target,)
            for target in targets:
                if not isinstance(target, ast.Name) or target.id not in self.metadata_fields:
                    continue
                name = target.id
                direct_fields.add(name)
                self._store_metadata_value(name, item.value, filename, metadata, unresolved)

        return metadata, unresolved, direct_fields

    def _store_metadata_value(self, name, expression, filename, metadata, unresolved):
        """Resolve and store one metadata value or its source expression."""
        if name == "RANK":
            resolved = self.resolver.resolve_rank(filename, expression)
            if resolved is not None:
                metadata[name], rank_label = resolved
                unresolved.pop(name, None)
                if rank_label:
                    metadata["RANK_LABEL"] = rank_label
                return

        try:
            metadata[name] = ast.literal_eval(expression)
            unresolved.pop(name, None)
        except ValueError, TypeError, SyntaxError, MemoryError, RecursionError:
            metadata.pop(name, None)
            unresolved[name] = ast.unparse(expression)

    def _resolve_inherited_rank(self, module_class, filename, metadata, direct_fields):
        """Populate RANK from a base class when the module does not define it."""
        if "RANK" in direct_fields:
            return

        inherited = self.resolver.inherited_attribute(filename, module_class, "RANK")
        if inherited is None:
            return

        rank_value, rank_label, _source_class = inherited
        metadata["RANK"] = rank_value
        if rank_label:
            metadata["RANK_LABEL"] = rank_label

    def __repr__(self) -> str:
        """Return a generic string representation of the instance."""
        return f"<{type(self).__name__} object at {hex(id(self))}>"
