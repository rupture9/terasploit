from dataclasses import dataclass


@dataclass
class JavaFile:
    """Describe a Java source file and its package directory."""

    package_path: str
    filename: str
    content: str


@dataclass
class ResourceFile:
    """Describe a resource file beneath the res directory."""

    rel_path: str
    content: str


@dataclass
class AssetFile:
    """Describe a binary or text file beneath the assets directory."""

    rel_path: str
    content: bytes


@dataclass
class LibJar:
    """Describe a prebuilt Java library archive."""

    filename: str
    content: bytes


@dataclass
class GradleWrapperFiles:
    """Store the Gradle project and wrapper file contents."""

    build_gradle: str  # root build.gradle
    settings_gradle: str
    app_build_gradle: str  # <module>/build.gradle
    gradle_properties: str = ""
    local_properties: str = ""
    gradle_wrapper_properties: str = ""  # gradle/wrapper/gradle-wrapper.properties
    gradlew: str = ""  # gradlew shell script contents
    gradle_wrapper_jar: bytes | None = None  # gradle/wrapper/gradle-wrapper.jar bytes
    module: str = "app"
