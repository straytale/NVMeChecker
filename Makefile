CC = gcc
CFLAGS = -Wall -Wextra -std=c11 -O2

TARGET = nvme_checker
SRC = main.c nvme_parse.c
HDR = nvme_parse.h

TEST_TARGET = tests/test_parse
TEST_SRC = tests/test_parse.c nvme_parse.c

DEMO_TARGET = tests/synthetic_demo
DEMO_SRC = tests/synthetic_demo.c nvme_parse.c

all: $(TARGET)

$(TARGET): $(SRC) $(HDR)
	$(CC) $(CFLAGS) -o $@ $(SRC)

$(TEST_TARGET): $(TEST_SRC) $(HDR)
	$(CC) $(CFLAGS) -o $@ $(TEST_SRC)

$(DEMO_TARGET): $(DEMO_SRC) $(HDR)
	$(CC) $(CFLAGS) -o $@ $(DEMO_SRC)

# Unit tests for the parsing/assessment logic (synthetic buffers,
# no NVMe hardware or root required).
test: $(TEST_TARGET)
	./$(TEST_TARGET)

# Print parser output for hand-built synthetic log pages; this is
# the source of the README output example.
demo: $(DEMO_TARGET)
	./$(DEMO_TARGET)

clean:
	rm -f $(TARGET) $(TEST_TARGET) $(DEMO_TARGET)

.PHONY: all clean test demo
