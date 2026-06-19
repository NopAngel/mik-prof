CC = gcc
CFLAGS = -Wall -Wextra
OBJ = mik
SOURCE = print.c main.c

Q = @

all:
	$(CC) $(SOURCE) -o $(OBJ) $(CFLAGS) 
	$(Q)echo "   DONE. "

clean:
	$(Q)rm $(OBJ)