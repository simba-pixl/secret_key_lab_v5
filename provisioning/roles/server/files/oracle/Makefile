CXXFLAGS = -O2 -Wall -std=c++11
LIBS = -lcrypto

all: build/server build/known_iv

build/server: server.cpp | build
	$(CXX) $(CXXFLAGS) server.cpp -o $@

build/known_iv: known_iv.cpp utils.hpp evp-encrypt.hpp | build
	$(CXX) $(CXXFLAGS) known_iv.cpp -o $@ $(LIBS)

build:
	mkdir -p build

clean:
	-rm -rf build
