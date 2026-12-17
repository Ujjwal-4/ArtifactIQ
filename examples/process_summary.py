"""Example standalone Volatility 3 plugin for ArtifactIQ."""
from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.plugins.windows import pslist


class ProcessSummary(interfaces.plugins.PluginInterface):
    """Count process list entries by recorded exit status."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls):
        return [
            requirements.ModuleRequirement(name="kernel", description="Windows kernel",
                                           architectures=["Intel32", "Intel64"]),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList,
                                            version=(3, 0, 0)),
        ]

    def _rows(self):
        counts = {"No exit recorded": 0, "Exit recorded": 0}
        for proc in pslist.PsList.list_processes(self.context, self.config["kernel"]):
            counts["Exit recorded" if int(proc.ExitTime.QuadPart) else "No exit recorded"] += 1
        for label, count in counts.items():
            yield 0, (label, count)

    def run(self):
        return renderers.TreeGrid([("Status", str), ("Processes", int)], self._rows())
