// The same private names as in target.cpp, to test ambiguous symbols

static volatile unsigned char duplicate[4] = {0xB2, 0xB2, 0xB2, 0xB2};

unsigned char readExtraDuplicate() { return duplicate[0]; }
