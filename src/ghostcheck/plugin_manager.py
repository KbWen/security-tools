import importlib
import pkgutil
import inspect
import logging
from typing import Dict, Type

from .interfaces import BaseScannerPlugin, BaseReporterPlugin

logger = logging.getLogger(__name__)


class PluginManager:
    def __init__(self):
        self._scanners: Dict[str, Type[BaseScannerPlugin]] = {}
        self._reporters: Dict[str, Type[BaseReporterPlugin]] = {}

    def load_scanners(self):
        """Discover and load built-in scanner plugins."""
        self._load_from_package('ghostcheck.checks', BaseScannerPlugin, self._scanners)

    def load_reporters(self):
        """Discover and load built-in reporter plugins."""
        self._load_from_package('ghostcheck.reporters', BaseReporterPlugin, self._reporters)

    def load_builtins(self):
        """Discover and load all built-in plugins from checks/ and reporters/ directories."""
        self.load_scanners()
        self.load_reporters()

    @staticmethod
    def _resolve_plugin_name(obj: Type, fallback_name: str) -> str:
        # Prefer static class metadata to avoid discovery-time instantiation side effects
        static_name = getattr(obj, 'plugin_name', None)
        if isinstance(static_name, str) and static_name.strip():
            return static_name.strip()

        raw_name_attr = obj.__dict__.get('name')
        if isinstance(raw_name_attr, str) and raw_name_attr.strip():
            return raw_name_attr.strip()

        # Fallback for custom/legacy plugins without static plugin_name
        try:
            instance = obj()
            inst_name = getattr(instance, 'name', None)
            if isinstance(inst_name, str) and inst_name.strip():
                return inst_name.strip()
        except Exception as e:
            logger.debug("Plugin %s requires constructor args; using fallback name %s (%s)", fallback_name, fallback_name.lower(), e)
        return fallback_name.lower()

    def _load_from_package(self, package_name: str, interface_class: Type, registry: Dict[str, Type]):
        try:
            package = importlib.import_module(package_name)
        except ImportError as e:
            logger.debug("Failed to import plugin package %s: %s", package_name, e)
            return

        for _, module_name, _ in pkgutil.iter_modules(package.__path__):
            full_module_name = f"{package_name}.{module_name}"
            try:
                module = importlib.import_module(full_module_name)
                for name, obj in inspect.getmembers(module, inspect.isclass):
                    if obj.__module__ != full_module_name:
                        continue
                    if issubclass(obj, interface_class) and obj is not interface_class and not inspect.isabstract(obj):
                        plugin_name = self._resolve_plugin_name(obj, name)
                        registry[plugin_name] = obj
            except Exception as e:
                logger.debug("Failed to load plugin module %s: %s", full_module_name, e)

    def get_scanner(self, name: str) -> Type[BaseScannerPlugin]:
        return self._scanners.get(name)

    def get_all_scanners(self) -> Dict[str, Type[BaseScannerPlugin]]:
        return self._scanners

    def get_reporter(self, name: str) -> Type[BaseReporterPlugin]:
        return self._reporters.get(name)

    def get_all_reporters(self) -> Dict[str, Type[BaseReporterPlugin]]:
        return self._reporters
