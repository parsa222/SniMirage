# SNI Mirage


random tests!!


No root access needed, but how ?



A normal program cannot forge packets, but it can make the kernel send the same stream position twice with different bytes

https://man7.org/linux/man-pages/man2/sendfile.2.html


https://github.com/torvalds/linux/blob/master/Documentation/filesystems/fuse/fuse-io-uring.rst#zero-copy

1. The decoy is written to a temporary file, and the file is memory-mapped.

2. The file is sent with sendfile(), which is zero-copy:<br>
  the kernel keeps a reference to the file pages instead of copying the bytes.

5. That first packet is sent with a low TTL (or an invalid IP option),<br>
   so it passes the filter but dies before the server.

6. The mapping is overwritten with the real bytes.

7. The server never acknowledged the packet,<br>
   so the kernel retransmits it, now reading the real bytes from the same pages.
