from terasploit.database.modules import ModuleDatabase
from terasploit.module.metadata import ModuleMetadataExtractor
from terasploit.ui.printf import success, warning


class ModuleRegistry:
    """Synchronize the module index with its persistent metadata database."""

    def __init__(self, module_index, database=None):
        self.module_index = module_index
        self.database = database or ModuleDatabase()
        self.extractor = ModuleMetadataExtractor()

    def synchronize_module_records(self):
        """Register new and changed modules without importing their source files."""
        modules = self.module_index.snapshot_module_paths()
        result = self.database.synchronize_module_records(modules, self.extractor)
        if result["registered"] or result["updated"] or result["removed"]:
            success(
                f"Module database synchronized: {result['total']} modules "
                f"({result['registered']} registered, {result['updated']} updated, "
                f"{result['removed']} removed)."
            )
        if result["failed"]:
            warning(f"Metadata extraction failed for {result['failed']} module(s).")

        return result

    def list_registered_modules(self, category=None):
        """Return registered module metadata, optionally filtered by category."""
        return self.database.list_module_records(category)

    def search_registered_modules(self, query, fuzzy=False):
        """Search registered module metadata."""
        return self.database.search_module_records(query, fuzzy=fuzzy)

    def get_registered_module(self, fullname):
        """Return metadata for one registered module."""
        return self.database.get_module_record(fullname)

    def get_registered_module_by_id(self, module_id):
        """Return metadata for a module's numeric database identifier."""
        return self.database.get_module_record_by_id(module_id)
