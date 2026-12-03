class Buf:
    """Manage a mutable byte buffer."""

    def __init__(self, data=b""):
        """Initialize the buffer."""
        self.buffer = bytearray(data)

    def add_buf(self, data):
        """Append data to the buffer."""
        self.buffer.extend(data)

    def __bytes__(self):
        """Return the buffer contents as bytes."""
        return bytes(self.buffer)

    def __len__(self):
        """Return the buffer size."""
        return len(self.buffer)

    def __getitem__(self, key):
        """Return buffer data by index or slice."""
        return self.buffer[key]

    def __setitem__(self, key, value):
        """Replace buffer data by index or slice."""
        self.buffer[key] = value
