CXX      ?= clang++
CPPFLAGS ?= -DHAVE_SENSOR
CXXFLAGS ?= -std=c++17 -Wall -Wextra -O2
LDLIBS   ?= -lpcap

TARGET = ids
SRC    = main.cpp auth.cpp core.cpp fileio.cpp ops.cpp record.cpp sensor.cpp util.cpp
OBJ    = $(SRC:.cpp=.o)
HDR    = auth.h core.h fileio.h ops.h record.h sensor.h util.h

.PHONY: all test clean

all: $(TARGET)

$(TARGET): $(OBJ)
	$(CXX) $(CXXFLAGS) -o $@ $(OBJ) $(LDLIBS)

%.o: %.cpp $(HDR)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -c $< -o $@

tests/test_sha256: tests/test_sha256.cpp auth.cpp fileio.cpp util.cpp $(HDR)
	$(CXX) $(CXXFLAGS) -o $@ tests/test_sha256.cpp auth.cpp fileio.cpp util.cpp

test: $(TARGET) tests/test_sha256
	./tests/test_sha256
	bash tests/run_checks.sh ./$(TARGET)
	bash tests/run_sensor_tests.sh ./$(TARGET)

clean:
	rm -f $(OBJ) $(TARGET) tests/test_sha256
