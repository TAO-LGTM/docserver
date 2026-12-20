CC      = gcc
CFLAGS  = -Wall -Wextra -O2 -g -D_GNU_SOURCE
LDFLAGS = -pthread
LDLIBS  = -lsqlite3 -lpthread

all: server client

server: server.o handler.o db.o
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

client: client.o
	$(CC) $(LDFLAGS) -o $@ $^

%.o: %.c
	$(CC) $(CFLAGS) -c $<

clean:
	rm -f server client *.o doc.db
	rm -rf uploads

.PHONY: all clean
