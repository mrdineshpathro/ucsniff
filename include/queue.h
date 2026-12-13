#include <pthread.h>

struct Queue{

	void (*funcPtr)();

	struct Queue *next;
};

struct Ifacelist{

	char *name;
	char *description;

	struct Ifacelist *next;
};

