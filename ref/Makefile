# Compiler and flags
CC = gcc
CFLAGS = -Wall -Wextra -fwrapv -gdwarf-4 -DSUPERCOP -O3 -march=native

# Source file
SRC = encrypt.c

# Targets
all: encrypt decrypt shared

# Build executables
encrypt: $(SRC)
	$(CC) $(CFLAGS) -o $@ $(SRC)

decrypt: $(SRC)
	$(CC) $(CFLAGS) -o $@ $(SRC)

# Build shared library with PIC
shared: $(SRC)
	$(CC) $(CFLAGS) -fPIC -c -o encrypt_pic.o $(SRC)
	$(CC) -fPIC -shared -o libladybug.so encrypt_pic.o -lc

clean:
	rm -f encrypt decrypt libladybug.so *.o

.PHONY: all clean