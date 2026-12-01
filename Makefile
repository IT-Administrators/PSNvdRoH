PROJECT = NvdClient
CONFIG = Release
OUTPUT_DIR = dist

DLL_PATH = $(PROJECT)/bin/$(CONFIG)/net8.0/$(PROJECT).dll

all: build copy

build:
	dotnet build $(PROJECT)/$(PROJECT).csproj -c $(CONFIG)

copy:
	mkdir -p $(OUTPUT_DIR)
	cp $(DLL_PATH) $(OUTPUT_DIR)/

clean:
	dotnet clean $(PROJECT)/$(PROJECT).csproj
	rm -rf $(OUTPUT_DIR)
