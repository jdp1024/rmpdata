# NMake Makefile for MSVC

TARGET = rmpdata.exe
SRC = main.c

CC = cl
CFLAGS = /std:c17 /MD /EHs-c- /O1 /GR- /Gw /Gy /Oy /GL /GF /GS- /Ob1 /Oi /volatileMetadata- /D_CRT_SECURE_NO_WARNINGS

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) /Fe$(TARGET) $(SRC) /link /ltcg /fixed /dynamicbase:no /release /merge:.rdata=.text /subsystem:CONSOLE /nocoffgrpinfo /EMITVOLATILEMETADATA:NO /OPT:ICF /OPT:REF /IGNORE:4265,4044 /map:m.map /striprtti /stub:stub.bin /emittoolversioninfo:no

clean:
	-if exist $(TARGET) del /Q $(TARGET)
	-if exist *.obj del /Q *.obj

rebuild: clean all

test: $(TARGET)
	powershell -NoProfile -File tests\test.ps1 $(TARGET)
