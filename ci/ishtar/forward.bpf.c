#include <linux/bpf.h>
#define SEC(name) __attribute__((section(name), used))
static long (*redirect)(unsigned int, unsigned long long) = (void *)23;
static long (*l3_checksum)(struct __sk_buff *, unsigned int, unsigned long long, unsigned long long, unsigned long long) = (void *)10;
SEC("classifier") int forward(struct __sk_buff *skb)
{
    unsigned char *data = (void *)(unsigned long)skb->data;
    unsigned char *end = (void *)(unsigned long)skb->data_end;
    unsigned int ttl;
    if (data + 80 > end) return 0;
    if (data[12] == 8 && data[13] == 0) {
        ttl = data[22];
        if (ttl <= 1) return 0;
        if (l3_checksum(skb, 24, ttl, ttl - 1, 2)) return 2;
        data = (void *)(unsigned long)skb->data;
        end = (void *)(unsigned long)skb->data_end;
        if (data + 80 > end) return 2;
        data[22] = ttl - 1;
    } else if (data[12] == 0x86 && data[13] == 0xdd) {
        ttl = data[21];
        if (ttl <= 1) return 0;
        data[21] = ttl - 1;
    } else return 0;
    return redirect(0x7abc0001, 0);
}
char bpf_license[] SEC("license") = "GPL";
