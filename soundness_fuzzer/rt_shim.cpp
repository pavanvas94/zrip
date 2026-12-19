#include <stdint.h>
extern "C" __attribute__((section(".text.patch"), aligned(64), used))
void __zrip_code_cave_anchor() {
    asm volatile(".rept 65536\n.byte 0xcc\n.endr");
}
extern "C" __attribute__((section(".rodata.patch"), aligned(64), used))
const uint8_t __zrip_rodata_cave_anchor[16384] = {1};
extern "C" __attribute__((section(".data.patch"), aligned(64), used))
uint8_t __zrip_data_cave_anchor[16384] = {1};
