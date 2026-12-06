#!/usr/bin/env python3
"""Apply the XNU-side warm-reset fix to a clean UniXNU-sheng checkout.

The firmware's SEC phase deliberately stamps the PMIC SDAM reboot-reason cell
with "bootloader" on every entry, so an unattended run always has a path back
to fastboot.  The bug is that an ordinary interactive boot never clears the
stamp: the next warm reset is then read by ABL as a bootloader request.

This patch keeps the SEC arming intact.  In EARLY_BOOT, once the XNU kernel is
actually running and has proven the SPMI cell writable, it clears the cell for
an interactive boot (the inherited uefi-watchdog token without autoreset) and
leaves it marked for an unattended autoreset run.  If the kernel never reaches
EARLY_BOOT the cell stays marked, so recovery still lands in fastboot.
"""
from pathlib import Path
import sys

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else 'UniXNU-sheng')


def replace_once(path: Path, old: str, new: str, label: str) -> None:
    text = path.read_text()
    count = text.count(old)
    if count != 1:
        raise SystemExit(f'{path}: expected one {label}, found {count}')
    path.write_text(text.replace(old, new, 1))


core = ROOT / 'package/BootResetCore.h'
replace_once(
    core,
    '// Sets the reboot-reason cell to "bootloader", leaving bit 0, and reads it back. 0 = written and verified.\n'
    'static inline int br_set_bootloader(',
    '// The reboot-reason bits (7:1) cleared to "normal boot", leaving bit 0.\n'
    'static inline uint8_t br_normal_boot_reason(uint8_t before) {return (uint8_t)(before & ~BR_REBOOT_MASK);}\n'
    '// The reboot-reason bits (7:1) set to "bootloader", leaving bit 0.\n'
    'static inline uint8_t br_bootloader_reason(uint8_t before) {\n'
    '  return (uint8_t)(br_normal_boot_reason(before) | (BR_REBOOT_BOOTLOADER << BR_REBOOT_SHIFT));\n'
    '}\n'
    '// Clears the reboot-reason cell to "normal boot", leaving bit 0, and reads it back. 0 = written and verified.\n'
    'static inline int br_clear_bootloader(volatile uint32_t *obs, volatile uint32_t *chn, const struct br_arbiter *a, int apid, uint8_t *before,\n'
    '                                      uint8_t *after) {\n'
    '  int rc = br_read8(obs, a, apid, BR_REBOOT_CELL, before);\n'
    '  if (rc) return 10 + rc;\n'
    '  uint8_t next = br_normal_boot_reason(*before);\n'
    '  rc = br_write8(chn, apid, BR_REBOOT_CELL, next);\n'
    '  if (rc) return 20 + rc;\n'
    '  rc = br_read8(obs, a, apid, BR_REBOOT_CELL, after);\n'
    '  if (rc) return 30 + rc;\n'
    '  return *after == next ? 0 : 40;\n'
    '}\n'
    '// Sets the reboot-reason cell to "bootloader", leaving bit 0, and reads it back. 0 = written and verified.\n'
    'static inline int br_set_bootloader(',
    'br_set_bootloader comment',
)
replace_once(
    core,
    '  uint8_t next = (uint8_t)((*before & ~BR_REBOOT_MASK) | (BR_REBOOT_BOOTLOADER << BR_REBOOT_SHIFT));',
    '  uint8_t next = br_bootloader_reason(*before);',
    'br_set_bootloader reason expression',
)

reset = ROOT / 'package/BootReset.c'
replace_once(
    reset,
    '  rc = br_set_bootloader(m.obs, m.chn, &m.a, m.f.apid, &before, &after);\n'
    '  snprintf(text, cap, "mark: cell %02x -> %02x rc=%d", before, after, rc);\n'
    '  unmap_all(&m);\n'
    '  return rc ? 10 + rc : 0;\n'
    '}\n'
    '\n'
    '// Gunyah accepts watchdog timeouts up to 32000 ms.',
    '  rc = br_set_bootloader(m.obs, m.chn, &m.a, m.f.apid, &before, &after);\n'
    '  snprintf(text, cap, "mark: cell %02x -> %02x rc=%d", before, after, rc);\n'
    '  unmap_all(&m);\n'
    '  return rc ? 10 + rc : 0;\n'
    '}\n'
    '\n'
    '// Clears the reboot-reason cell to "normal boot" and verifies it, without restarting. On an ordinary boot this removes the reason the\n'
    '// firmware\'s guard left behind, so later restarts boot the OS instead of fastboot.\n'
    'int boot_reset_clear_bootloader(char *text, unsigned cap) {\n'
    '  struct reset_maps m;\n'
    '  uint8_t before = 0xff, after = 0xff;\n'
    '  int rc = open_maps(&m, 1);\n'
    '  if (rc) {snprintf(text, cap, "clear refused: open=%d find=%d", rc, m.find); unmap_all(&m); return rc;}\n'
    '  if (m.f.owner != m.a.ee) {snprintf(text, cap, "clear refused: apid %d is owned by EE %d", m.f.apid, m.f.owner); unmap_all(&m); return 5;}\n'
    '  rc = br_clear_bootloader(m.obs, m.chn, &m.a, m.f.apid, &before, &after);\n'
    '  snprintf(text, cap, "clear: cell %02x -> %02x rc=%d", before, after, rc);\n'
    '  unmap_all(&m);\n'
    '  return rc ? 10 + rc : 0;\n'
    '}\n'
    '\n'
    '// Gunyah accepts watchdog timeouts up to 32000 ms.',
    'boot_reset_mark_bootloader tail',
)

log = ROOT / 'package/BootLog.c'
replace_once(
    log,
    'extern int boot_reset_mark_bootloader(char *, unsigned) __attribute__((weak_import));\n',
    'extern int boot_reset_mark_bootloader(char *, unsigned) __attribute__((weak_import));\n'
    'extern int boot_reset_clear_bootloader(char *, unsigned) __attribute__((weak_import));\n',
    'boot_reset_mark_bootloader import',
)
replace_once(
    log,
    'static char boot_log_reset_probe_text[240], boot_log_reset_result[120], boot_log_reset_mark[64], boot_log_reset_watchdog[120];',
    'static char boot_log_reset_probe_text[240], boot_log_reset_result[120], boot_log_reset_mark[64], boot_log_reset_clear[64],\n'
    '            boot_log_reset_watchdog[120];',
    'reset log buffer declaration',
)
replace_once(
    log,
    '    if (boot_log_reset_mark[0]) at = put(out, at, cap, boot_log_reset_mark, sizeof boot_log_reset_mark);\n',
    '    if (boot_log_reset_mark[0]) at = put(out, at, cap, boot_log_reset_mark, sizeof boot_log_reset_mark);\n'
    '    if (boot_log_reset_clear[0]) at = put(out, at, cap, boot_log_reset_clear, sizeof boot_log_reset_clear);\n',
    'reset log mark line',
)
replace_once(
    log,
    '// EARLY_BOOT takes over the firmware watchdog before memory adoption and IOKit startup.\n'
    '// autoreset sets a ping deadline; the firmware\'s bootloader reboot reason persists across the handoff.\n',
    '// EARLY_BOOT takes over the firmware watchdog before memory adoption and IOKit startup.\n'
    '// The firmware\'s guard marks the SDAM reboot reason on every boot, which sends every later reset to fastboot. Unattended runs keep that\n'
    '// mark: autoreset sets a ping deadline and its orderly reboot or a watchdog bite must return to fastboot. An interactive boot clears it\n'
    '// once here, so a restart from macOS boots the OS; the explicit fastboot paths below still mark it themselves.\n',
    'boot_reset_arm comment',
)
replace_once(
    log,
    '    if (&boot_reset_mark_bootloader) boot_reset_mark_bootloader(boot_log_reset_mark, sizeof boot_log_reset_mark);\n'
    '    if (&boot_reset_watchdog) boot_reset_watchdog(autoreset ? autoreset + 30 : 0, boot_log_reset_watchdog, sizeof boot_log_reset_watchdog);',
    '    if (autoreset) {\n'
    '      if (&boot_reset_mark_bootloader) boot_reset_mark_bootloader(boot_log_reset_mark, sizeof boot_log_reset_mark);\n'
    '    } else if (&boot_reset_clear_bootloader) {\n'
    '      boot_reset_clear_bootloader(boot_log_reset_clear, sizeof boot_log_reset_clear);\n'
    '    }\n'
    '    if (&boot_reset_watchdog) boot_reset_watchdog(autoreset ? autoreset + 30 : 0, boot_log_reset_watchdog, sizeof boot_log_reset_watchdog);',
    'boot_reset_arm mark/clear branch',
)

print('warm-reset XNU clear patch applied:')
for path in (core, reset, log):
    print(f'  {path}')
