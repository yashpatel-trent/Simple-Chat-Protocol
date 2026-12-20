// File: protocol.h
//Name: Yash Patel
// ID: 0760718
// Assignment 3
// Version 3: added cipher field so messages can be scrambled (ROT)
// Port 50718. name max chars is 20. max message 256 chars.
// client verbs: login, message, who, bye, ack
// server verbs: welcome, deliver, joined, left, wholist, goodbyes, ack, error
// packet is 348 bytes
// max 5 cliets
// The client stores the last 32 packets.
// As in the UDP checksum in class.
// Take two bytes, sum them, wrap around the overflow and invert the bits.
// The client places this value into the packet header.
// The server verifies this value.

#define VERSION 3
#define PORT 50718  //50000 + last 4 digits of student number (0718)

//     SIZE    LIMITS
#define NAME_LEN 21  // max username: 20 chars + 1
#define DATA_LEN 257 // max text: 256 + 1

//     VERBS SENT BY THE CLIENT
#define VERB_LOGIN     1   // join: source = plus username
#define VERB_MSG       2   // message; dest = username or "all"
#define VERB_WHO       3   // client joined the chat
#define VERB_BYE       4   // client left that chat
#define VERB_ACK       5   // client checks and confirms if the message is received

//     VERBS SENT BY THE SERVER
#define VERB_WELCOME  10   // login accepted
#define VERB_DELIVER  11   // you have a message from ...
#define VERB_JOINED   12   // Everyone is informed on who joined the chat
#define VERB_LEFT     13   // Everyone is informed on who left that chat
#define VERB_WHOLIST  14   // List of username that replies to who
#define VERB_GOODBYE  15   // Says goodbye
#define VERB_ACK_SRV  16   // checks if the message has passed on
#define VERB_ERROR    17   // If something that went wrong
#define VERB_NAK      18   // bad checksum, send packet again (data = packet number)

//  PACKET (still 348 bytes)
// The checksum took 2 bytes from reserved, so every other field
// stays in the same place as version 1
struct packet {
	int num_packet;			// counts each time packet is sent
	int version;			// 3
	char source[NAME_LEN];		// where did the packet come from
	char dest[NAME_LEN];		// Where the packet is going to (Username, server)
	int verb;			// what type of packet
	unsigned short checksum;	// checksum of data
	unsigned char cipher;		// NEW v3: how the message is scrambled (0 = none, 1 = ROT)
	char reserved[29];		// was 30, 1 byte went to cipher
	char data[DATA_LEN]; };		// message (up to 256 char)

#define MAX_CLIENTS 5            // Max 5 clients
#define ERROR_RATE 0.9000	// random number above this = corrupt checksum (about 10%)
#define SAVED 32		// how many sent packets the client keeps for resending

#define CIPHER_NONE 0		// message is plain text
#define CIPHER_ROT  1		// message is scrambled with ROT (shift is in secret.txt, NOT in the packet)
#define SECRET_FILE "secret.txt"	// shared secret: how many places to shift

// Internet checksum like the UDP one from class
// data = the bytes to check, len = how many bytes there are
// returns the 16-bit checksum that goes in the header
static unsigned short checksum(const char *data, int len) {
	const unsigned char *Bytes = (const unsigned char *)data;
	unsigned int Total = 0;
	int pos = 0;

	//goes by 2 data 2 bytes one by one
	while (pos < len) {
		// first byte is the high part
		unsigned int Word = Bytes[pos] << 8;	
		if (pos + 1 < len)
		// second one is the low part
			Word = Word + Bytes[pos + 1];	
		Total = Total + Word;

		//Past 16, add the extra back on
		if (Total > 0xFFFF)
			Total = (Total & 0xFFFF) + 1;

		pos = pos + 2;
	}

	// flip all the bits and keep 16 of them
	return (unsigned short)(~Total & 0xFFFF);
}
