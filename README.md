### SNI-Based Censorship Evasion Without Root Access (Proof of Concept)

The idea is to make a censorship middlebox see a fake SNI, while the actual server receives the real one.

### how?

Some censorship systems inspect the TLS ClientHello to extract the Server Name Indication (SNI) and decide whether to allow or block the connection.

The problem is that **we need the decoy SNI to reach the middlebox, but not the server.** otherwise, the server might select the wrong TLS certificate.

There's another challenge: the middlebox must not only accept the decoy, but also allow the real payload afterward (some middleboxes only inspect the initial ClientHello, some  reassemble TCP streams , some inspect retransmission,...)

the trick is to exploit this difference in what the middlebox and the server see :D 

### No root access needed, but how?

Normally, a user-space program can't forge arbitrary TCP packets. but, under certain conditions, we can make the kernel send different bytes at the same TCP sequence position:

1. write the decoy payload to a temporary file and memory-map it.

2. send it using sendfile(), which uses zero-copy. the kernel keeps a reference of the file's pages instead of copying the payload

3. send the initial packet with a low TTL (or invalid IP option), so it reaches the middlebox but gets dropped before reaching the server

4. overwrite the memory-mapped file with the real payload before TCP retransmission (winning the race condition)

5. since the server never acknowledged the original packet, the kernel retransmits it, now containing the real bytes! and the middlebox has already decided to allow the connection because it saw an SNI on its allowlist.

### technical details


![send_file](imgs/0.png)
With sendfile(), the packet in the kernel's retransmission queue holds pointers to the original file pages instead of keeping its own copy of the payload (to avoid unnecessary overhead)

![diagram](imgs/1.png)


sendfile() uses file descriptors to identify the source file / dest socket. instead of copying the bytes,  sk_buff holds pointers to the original file pages. during retransmission,the kernel clones the sk_buff, but both still point to the same underlying data

Here is the [Linux TCP source code](https://github.com/torvalds/linux/blob/master/net/ipv4/tcp_output.c)

![TCP retransmission using skb_clone()](imgs/2.png)
https://github.com/torvalds/linux/blob/adc218676eef25575469234709c2d87185ca223a/net/ipv4/tcp_output.c#L1312


So if we change the pages right before retransmission, the kernel  sends the new data :D


they even warned us about this in the manuals: 

>      If out_fd refers to a socket or pipe with zero-copy support, callers must ensure the transferred portions of the file referred to by in_fd remain unmodified until the reader on the other end of out_fd has consumed the transferred data.


https://man7.org/linux/man-pages/man2/sendfile.2.html#NOTES 

But here we're intentionally modifying it to get control  over retransmitted packets without root access, lol.





## Further Reading

Linux TCP retransmission source code: https://github.com/torvalds/linux/blob/adc218676eef25575469234709c2d87185ca223a/net/ipv4/tcp_output.c#L1312

 sendfile() man: https://man7.org/linux/man-pages/man2/sendfile.2.html

kernel internals (splice and sendfile): https://kernel-internals.org/io/splice-sendfile/

MSG_ZEROCOPY DOCS: https://docs.kernel.org/networking/msg_zerocopy.html




## Related Projects / acknowledgements



https://github.com/bol-van/zapret2

https://github.com/patterniha/SNI-Spoofing

https://github.com/nfqws/nfqws2-keenetic

https://github.com/xtls/xray-core

https://github.com/GFW-knocker/gfw_resist_tls_proxy

https://github.com/ValdikSS/GoodbyeDPI

## Disclaimer

for research and learning purposes. You are solely responsible for how you use it
