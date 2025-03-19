import logging


class SurfException(Exception):
    """Base exception for the framework."""

    def __init__(self, message: str) -> None:
        """
        Initializes a new SurfException instance.

        Args:
            message: The error message.
        """
        super().__init__(message)
        logger = logging.getLogger(__name__)
        logger.error(message)
        self.message = message


class ConfigError(SurfException):
    """Exception raised for invalid configuration files."""

    def __init__(self, message: str) -> None:
        """
        Initializes a new ConfigError instance.

        Args:
            message: The error message.
        """
        super().__init__(message)
        self.message = message

    def __str__(self) -> str:
        """Returns the error message as a string."""
        return f"ConfigError: {self.message}"


class EmptyReportError(SurfException):
    """Exception raised when a report is empty."""

    def __init__(self, message: str) -> None:
        """
        Initializes a new EmptyReportError instance.

        Args:
            message: The error message.
        """
        super().__init__(message)
        self.message = message

    def __str__(self) -> str:
        """Returns the error message as a string."""
        return f"EmptyReportError: {self.message}"
