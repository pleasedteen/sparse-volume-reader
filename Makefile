CXX      ?= g++
CXXFLAGS ?= -std=c++17 -O2 -g -Wall -Wextra
BIN      := bin

CORE_OBJ := src/crc32.o src/scanner.o src/catalog.o

all: $(BIN)/vdarchd $(BIN)/vdarch-build

$(BIN):
	mkdir -p $(BIN)

$(BIN)/vdarchd: src/server.o $(CORE_OBJ) | $(BIN)
	$(CXX) $(CXXFLAGS) -o $@ $^

$(BIN)/vdarch-build: src/builder.o src/crc32.o | $(BIN)
	$(CXX) $(CXXFLAGS) -o $@ $^

src/%.o: src/%.cpp src/*.hpp
	$(CXX) $(CXXFLAGS) -c -o $@ $<

clean:
	rm -f src/*.o
	rm -rf $(BIN)

.PHONY: all clean
