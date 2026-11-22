# Build the CipherLint C++ front-end with g++ (python build.py does the same and
# also supports clang++ and MSVC).
CXX      ?= g++
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wno-unused-parameter
SRC      := $(wildcard frontend/src/*.cpp)
HDR      := $(wildcard frontend/src/*.h)
EXE      := $(if $(filter Windows_NT,$(OS)),.exe,)
BIN      := bin/cipherlint_frontend$(EXE)
LDFLAGS  += $(if $(filter Windows_NT,$(OS)),-Wl$(comma)--stack$(comma)16777216,)
comma    := ,

all: $(BIN)

$(BIN): $(SRC) $(HDR)
	@mkdir -p bin
	$(CXX) $(CXXFLAGS) -o $@ $(SRC) $(LDFLAGS)

test: $(BIN)
	python -m unittest discover -s tests -v

demo: $(BIN)
	python cipherlint.py test_project/ --mode security

clean:
	rm -rf bin build cipherlint_out

.PHONY: all test demo clean
