/* What a Linux kernel module's metadata looks like: .modinfo strings, the
   __versions table and the module structure's name. Nothing here runs. */
#define INFO(tag, text) \
  __attribute__((section(".modinfo"), used, aligned(1))) static const char modinfo_##tag[] = #tag "=" text
INFO(license, "GPL");
INFO(author, "repX fixtures");
INFO(description, "A module for testing repX");
INFO(vermagic, "6.1.0 SMP preempt mod_unload ");
INFO(depends, "");
INFO(name, "repx_fixture");
INFO(srcversion, "0123456789ABCDEF0123456");

struct modversion_info { unsigned long crc; char name[64 - sizeof(unsigned long)]; };
__attribute__((section("__versions"), used, aligned(8))) static const struct modversion_info versions[] = {
    {0x12345678, "module_layout"},
    {0x9abcdef0, "printk"},
    {0x0badf00d, "__fentry__"},
};

struct module { int state; void *next, *prev; char name[56]; };
__attribute__((section(".gnu.linkonce.this_module"), used)) struct module __this_module = {0, 0, 0, "repx_fixture"};

extern int printk(const char *, ...);
int init_module(void) { return printk("repX fixture loaded\n"); }
void cleanup_module(void) { printk("repX fixture gone\n"); }
