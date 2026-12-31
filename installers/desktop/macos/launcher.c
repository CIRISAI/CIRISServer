/* CIRIS.app's executable: payload.json's launch_argv, run from the payload.
 *
 * A program and not a script, so that it carries a code signature of its own
 * and names the Mac it runs on (arm64 or x86_64).
 *
 * Never the payload's bin/ciris-agent (it names the build machine's
 * interpreter), never -I or -s (ciris-no-user-site.pth keeps the user site out).
 */
#include <limits.h>
#include <mach-o/dyld.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    char raw[PATH_MAX], dir[PATH_MAX], payload[PATH_MAX], python[PATH_MAX];
    uint32_t size = sizeof raw;
    if (_NSGetExecutablePath(raw, &size) != 0 || realpath(raw, dir) == NULL) {
        perror("CIRIS: where am I");
        return 1;
    }
    for (int i = 0; i < 2; i++) *strrchr(dir, '/') = '\0'; /* Contents/MacOS/CIRIS -> Contents */
    if (snprintf(payload, sizeof payload, "%s/Resources/payload", dir) >= (int)sizeof payload ||
        snprintf(python, sizeof python, "%s/python/bin/python3", payload) >= (int)sizeof python) {
        fprintf(stderr, "CIRIS: this path is too long: %s\n", dir);
        return 1;
    }
    if (chdir(payload) != 0) {
        perror(payload);
        return 1;
    }
    /* A .pyc written into the app is a file its signature doesn't know. */
    setenv("PYTHONDONTWRITEBYTECODE", "1", 1);

    char **args = calloc((size_t)argc + 3, sizeof *args);
    if (args == NULL) return 1;
    args[0] = python;
    args[1] = "-m";
    args[2] = "ciris_engine.cli";
    for (int i = 1; i < argc; i++) args[i + 2] = argv[i];
    execv(python, args);
    perror(python);
    return 1;
}
