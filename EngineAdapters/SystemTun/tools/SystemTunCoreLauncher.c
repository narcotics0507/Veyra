#include "VeyraSystemTun.h"

/* Build as an ordinary executable, never setuid. The root service invokes it
 * only through veyratun_prepare_spawn's fixed executable/descriptor allowlist
 * and durable journal-before-commit gate.
 * All activation is fail-closed outside the authorized disposable guest.
 */
int main(int argc, char *argv[]) {
    veyratun_core_launcher_main(argc, argv);
}
