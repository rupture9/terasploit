class AndroidSdkError(RuntimeError):
    """Report an Android SDK configuration or lookup failure."""


class BuildStepError(RuntimeError):
    """Represent a failed Android build-tool command."""

    def __init__(self, step, result):
        """Store the failed step and its process result."""
        self.step = step
        self.result = result
        super().__init__(f"{step} failed (exit {result.returncode}):\n{result.stderr or result.stdout}")


class GradleError(RuntimeError):
    """Report a Gradle build or project configuration failure."""


class GradleCacheError(RuntimeError):
    """Report a failure installing or locating a cached Gradle distribution."""
