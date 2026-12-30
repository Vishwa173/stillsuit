// Path hiding without a race (day 12): the path lives in a file-backed page this process has never
// touched. A tracepoint can't fault pages in, so the openat tracepoint reads nothing; the kernel's
// own copy (getname) faults the page in and opens the file. Only the BPF LSM hook sees it.
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>
int main(int argc, char **argv) {
	const char *target = argc > 1 ? argv[1] : "/tmp/secret";
	int fd = open("/tmp/pathfile", O_CREAT | O_RDWR | O_TRUNC, 0600);
	int n = 0;
	while (target[n]) n++;
	write(fd, target, n + 1);
	close(fd);
	fd = open("/tmp/pathfile", O_RDONLY);
	const char *p = mmap(0, 4096, PROT_READ, MAP_PRIVATE, fd, 0); // no MAP_POPULATE: not faulted in
	int s = open(p, O_RDONLY);
	return s < 0;
}
