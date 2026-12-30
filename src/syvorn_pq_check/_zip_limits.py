"""Bound metadata consumed by zipfile before it can allocate ZipInfo objects."""
import struct
import zipfile


class ZipMetadataLimit(Exception):
    pass


class BoundedZipInput:
    # The central directory is read in one call by zipfile. Other metadata
    # reads are small; member reads are delegated after the directory is loaded.
    def __init__(self, handle, max_entries, max_bytes):
        self.handle = handle
        self.max_entries = max_entries
        self.max_bytes = max_bytes
        self.checking_directory = True

    def __getattr__(self, name):
        return getattr(self.handle, name)

    def read(self, size=-1):
        # zipfile also uses read() from at most 64 KiB before EOF to find
        # the comment and end record. Bound that read independently.
        if size < 0 and self.checking_directory:
            return self.handle.read(65_558)
        if self.checking_directory and size > self.max_bytes:
            raise ZipMetadataLimit
        data = self.handle.read(size)
        if self.checking_directory and len(data) >= 46 and data.startswith(b"PK\x01\x02"):
            offset = count = 0
            while offset < len(data):
                if offset + 46 > len(data) or not data.startswith(b"PK\x01\x02", offset):
                    raise zipfile.BadZipFile("Invalid central directory entry")
                count += 1
                if count > self.max_entries:
                    raise ZipMetadataLimit
                offset += 46 + sum(struct.unpack_from("<HHH", data, offset + 28))
            if offset != len(data):
                raise zipfile.BadZipFile("Truncated central directory entry")
        return data
