CC = $(CC_m)
CFLAGS = $(CFLAGS_m) -I.
BITS = 64

all: encrypt.o
	$(CC) -o encrypt encrypt.o

encrypt.o: encrypt.c api.h crypto_aead.h
	$(CC) $(CFLAGS) -c encrypt.c

clean:
	-rm -f encrypt.o encrypt
