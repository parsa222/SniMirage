### random testings (more like a proof of concept)


 #### No root access needed, but how?

a normal program (in user space) cannot forge packets,<br> but it can make the kernel send the same stream position twice with different bytes.

1 - the decoy is written to a temporary file, and the file is memory mapped.

2 - the file is sent with sendfile(), which is zero-copy:<br>
   the kernel keeps a reference to the file's pages instead of copying the bytes.
   
3 - that first packet is sent with a low TTL (or an invalid IP option), <br>so it
   passes the filter rule but dies before the server.
   
4 - the mapping is overwritten with the real bytes (winning the race condition)
  
5 - the server never acknowledged the packet, so the kernel retransmits it,<br>
   now reading the real bytes from the same pages.
   

   

## Why the retransmission carries the new bytes

The packet waiting in the kernel's retransmission queue does not hold its own
copy of the payload. <br>Its sk_buff (the kernel's packet descriptor) only holds
references to the file's pages.<br>
on a retransmission the kernel clones the
descriptor, <br>and the clone shares the same pages:

https://github.com/torvalds/linux/blob/adc218676eef25575469234709c2d87185ca223a/net/ipv4/tcp_output.c#L1312

So the bytes are read from the page when the packet goes out, and by then the page holds the real data.

The sendfile manual warns us about it : <br>
the file must "remain unmodified until the reader on the other end has consumed the transferred data"<br> https://man7.org/linux/man-pages/man2/sendfile.2.html<br> 


https://kernel-internals.org/io/splice-sendfile/ 



(but we can modify the mapped file on puporse in order to have more control over the packet without root access lol )
Background on zero-copy:
<br>https://kernel-internals.org/io/splice-sendfile/  
<br>https://docs.kernel.org/networking/msg_zerocopy.html


