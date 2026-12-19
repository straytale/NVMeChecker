CC = gcc
CFLAGS = -Wall -Wextra -std=c11 -O2
# Strict build: pedantic-clean (-Wpedantic) with warnings as errors.
# The 128-bit fields use an __extension__ typedef in nvme_parse.h so
# -Wpedantic stays quiet about unsigned __int128 itself.
STRICT_CFLAGS = -Wall -Wextra -Wpedantic -Werror -std=c11 -O2
SAN_CFLAGS = -Wall -Wextra -Wpedantic -Werror -std=c11 -O1 -g \
             -fsanitize=address,undefined -fno-sanitize-recover=all

TARGET = nvme_checker
SRC = main.c nvme_parse.c
HDR = nvme_parse.h

TEST_TARGET = tests/test_parse
TEST_SRC = tests/test_parse.c nvme_parse.c

DEMO_TARGET = tests/synthetic_demo
DEMO_SRC = tests/synthetic_demo.c nvme_parse.c

FUZZ_TARGET = tests/fuzz_parse
FUZZ_SRC = tests/fuzz_parse.c nvme_parse.c

ASAN_TEST_TARGET = tests/test_parse_asan
ASAN_FUZZ_TARGET = tests/fuzz_parse_asan

all: $(TARGET)

$(TARGET): $(SRC) $(HDR)
	$(CC) $(CFLAGS) -o $@ $(SRC)

$(TEST_TARGET): $(TEST_SRC) $(HDR)
	$(CC) $(CFLAGS) -o $@ $(TEST_SRC)

$(DEMO_TARGET): $(DEMO_SRC) $(HDR)
	$(CC) $(CFLAGS) -o $@ $(DEMO_SRC)

$(FUZZ_TARGET): $(FUZZ_SRC) $(HDR)
	$(CC) $(CFLAGS) -o $@ $(FUZZ_SRC)

$(ASAN_TEST_TARGET): $(TEST_SRC) $(HDR)
	$(CC) $(SAN_CFLAGS) -o $@ $(TEST_SRC)

$(ASAN_FUZZ_TARGET): $(FUZZ_SRC) $(HDR)
	$(CC) $(SAN_CFLAGS) -o $@ $(FUZZ_SRC)

# Unit tests for the parsing/assessment logic (synthetic buffers,
# no NVMe hardware or root required).
test: $(TEST_TARGET)
	./$(TEST_TARGET)

# Print parser output for hand-built synthetic log pages; this is
# the source of the README output example.
demo: $(DEMO_TARGET)
	./$(DEMO_TARGET)

# Deterministic fuzz run (fixed seed): random, truncated and
# mutated buffers against every parser. Plain build.
fuzz: $(FUZZ_TARGET)
	./$(FUZZ_TARGET) 20000

# Unit tests + fuzz under AddressSanitizer and UBSan.
test-asan: $(ASAN_TEST_TARGET) $(ASAN_FUZZ_TARGET)
	./$(ASAN_TEST_TARGET)
	./$(ASAN_FUZZ_TARGET) 50000

# Everything that can run without hardware: strict-warning build
# of the tool and the tests, unit tests, sanitizer tests, fuzz.
check:
	$(CC) $(STRICT_CFLAGS) -o $(TARGET) $(SRC)
	$(CC) $(STRICT_CFLAGS) -o $(TEST_TARGET) $(TEST_SRC)
	$(CC) $(STRICT_CFLAGS) -o $(DEMO_TARGET) $(DEMO_SRC)
	./$(TEST_TARGET)
	$(MAKE) test-asan

clean:
	rm -f $(TARGET) $(TEST_TARGET) $(DEMO_TARGET) $(FUZZ_TARGET) \
	      $(ASAN_TEST_TARGET) $(ASAN_FUZZ_TARGET)

.PHONY: all clean test demo fuzz test-asan check
