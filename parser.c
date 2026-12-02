#include <stdio.h>
#include <Windows.h>

static void find_disk_address(WORD numofsections, IMAGE_SECTION_HEADER *sectionheader,DWORD variable , DWORD *returnvalue) {
	for (int i = 0; i < numofsections; i++) {

		if (sectionheader[i].VirtualAddress <= variable
			&&
			variable < sectionheader[i].VirtualAddress + sectionheader[i].SizeOfRawData) {
			DWORD offset = variable - sectionheader[i].VirtualAddress;
			*returnvalue = sectionheader[i].PointerToRawData + offset;
		}
	}
}

static void find_functions(FILE* fptr, DWORD num_of_sections, IMAGE_SECTION_HEADER* sectionheader ,DWORD original_first_thunk) {
	DWORD original_first_thunk_disk_address = 0;
	find_disk_address(num_of_sections,sectionheader,original_first_thunk,&original_first_thunk_disk_address);
	fseek(fptr, original_first_thunk_disk_address, SEEK_SET);
	int i = 0;
	printf("Functions:    ");
	while (TRUE) {
		// read image thunk datas
		fseek(fptr, original_first_thunk_disk_address+ sizeof(IMAGE_THUNK_DATA64) * i, SEEK_SET);
		IMAGE_THUNK_DATA64* image_thunk_data = malloc(sizeof(IMAGE_THUNK_DATA64));
		fread(image_thunk_data, sizeof(ULONGLONG), 1, fptr);
		ULONGLONG thunk = image_thunk_data->u1.AddressOfData;
		if (thunk == 0) {
			free(image_thunk_data);
			break;
		}
		if ((thunk & 0x8000000000000000ULL) != 0) {
			i++;
			free(image_thunk_data);
			continue;
		}
		// find function name disk adress 
		DWORD function_disk_address = 0;
		find_disk_address(num_of_sections, sectionheader, thunk, &function_disk_address);
		fseek(fptr, function_disk_address+2, SEEK_SET);
		char buf[256] = { 0 };
		int idx = 0;
		while (idx < sizeof(buf) - 1) {
			int ch = fgetc(fptr);
			if (ch == EOF || ch == '\0') {
				break;
			}
			buf[idx++] = (char)ch;
		}
		buf[idx] = '\0';
		printf("%s, ", buf);
		free(image_thunk_data);
		i++;
	}
	printf("\n\n");
	
}
static void find_dll_and_functions(FILE *fptr,DWORD num_of_sections,IMAGE_SECTION_HEADER *sectionheader,DWORD importt_disk_address) {
	int i = 1;
	while (TRUE) {
		// find image_import_descriptor
		IMAGE_IMPORT_DESCRIPTOR* import_table = malloc(sizeof(IMAGE_IMPORT_DESCRIPTOR));
		fread(import_table, sizeof(IMAGE_IMPORT_DESCRIPTOR), 1, fptr);
		if (!import_table->Name) {
			free(import_table);
			break;
		}
		// find dll name disk address
		DWORD namediskaddr = 0;
		find_disk_address(num_of_sections, sectionheader, import_table->Name, &namediskaddr);
		char buf[256] = { 0 };
		fseek(fptr, namediskaddr, SEEK_SET);
		//read it to buffer
		int idx = 0;
		while (idx < sizeof(buf) - 1) {
			int ch = fgetc(fptr);
			if (ch == EOF || ch == '\0') {
				break;
			}
			buf[idx++] = (char)ch;
		}
		buf[idx] = '\0'; 

		printf("DLL Name: %s\n", buf);
		// find functions
		find_functions(fptr,num_of_sections,sectionheader,import_table->OriginalFirstThunk);
		fseek(fptr, importt_disk_address + sizeof(IMAGE_IMPORT_DESCRIPTOR) * i, SEEK_SET);
		free(import_table);
		i++;
	}
}



int main(int argc, char* argv[]) {
	if (argc < 2) {
		fprintf(stderr, "missing argument");
		return 1;
	}
	// Open File
	char *filename = argv[1];
	printf("Filename :%s\n", filename);
	FILE *fptr = fopen(filename, "rb");
	if (!fptr) {
		fprintf(stderr, "File Error");
		return 1;
	}
	//IMAGE DOS HEADER 
	long start = ftell(fptr);
	fseek(fptr, 0, SEEK_END);
	long end = ftell(fptr);
	IMAGE_DOS_HEADER* dosheader = malloc(sizeof(IMAGE_DOS_HEADER));
    fseek(fptr, 0, SEEK_SET);
    fread(dosheader, sizeof(IMAGE_DOS_HEADER), 1, fptr);
	WORD magic = dosheader->e_magic;
	if (magic != 23117) {
		free(dosheader);
		fclose(fptr);
		fprintf(stderr, "File is not PE");
		return 1;
	}
	// NT HEADER
	LONG lfanew = dosheader->e_lfanew;
	fseek(fptr, lfanew, SEEK_SET);
	IMAGE_NT_HEADERS* ntheaders = malloc(sizeof(IMAGE_NT_HEADERS));
	fread(ntheaders, sizeof(IMAGE_NT_HEADERS), 1, fptr);
	DWORD signature = ntheaders->Signature;
	if (signature != 17744) {
		free(dosheader);
		free(ntheaders);
		fclose(fptr);
		fprintf(stderr, "File is not PE");
		return 1;
	}
	// Find Import Table Disk Address
	WORD num_of_sections = ntheaders->FileHeader.NumberOfSections;
	IMAGE_SECTION_HEADER* sectionheader = malloc(sizeof(IMAGE_SECTION_HEADER)*num_of_sections);
	fseek(fptr, lfanew+sizeof(IMAGE_NT_HEADERS), SEEK_SET);
	fread(sectionheader, sizeof(IMAGE_SECTION_HEADER) * num_of_sections, 1, fptr);
	DWORD import_table_virtual_address = ntheaders->OptionalHeader.DataDirectory[1].VirtualAddress;
	DWORD import_table_disk_address = 0;
	find_disk_address(num_of_sections, sectionheader, import_table_virtual_address, &import_table_disk_address);
	if (!import_table_disk_address) {
		fprintf(stderr,"Not Found Import Table");
		return 1;
	}
	fseek(fptr, import_table_disk_address, SEEK_SET);
	// find dll and functions
	find_dll_and_functions(fptr, num_of_sections, sectionheader, import_table_disk_address);
	// free heaps and close file
	free(dosheader);
	free(ntheaders);
	free(sectionheader);
	fclose(fptr);
	return 0;
}

