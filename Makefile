# Compiler and flags
CC = gcc
CFLAGS = -O2 -Wall

# Target executable name
TARGET = ladybug_aead

# Source files
SRCS = encrypt.c

all: $(TARGET)

$(TARGET): $(SRCS) crypto_aead.h api.h;
	$(CC) $(CFLAGS) -o $(TARGET) $(SRCS)

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(TARGET)
