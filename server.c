// File: server.c
//Name: Yash Patel
//ID: 0760718
//Date: Nov 30, 2026
//Version 3: passes scrambled (ROT) messages on without reading them, and
//           prints the scrambled text so you can see the server can't read it
//Sources:
// - COIS 3380 Network Sockets notes: socket(), bind(), select() (slides 15, 36-45, 67-74)
// - Beej's Guide to Network Programming (https://beej.us/guide/bgnet/)
// - COIS 4310 Chapter 3 slides: Internet checksum, RDT 2.0 (ACK/NAK)

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/select.h>
#include "protocol.h"

		// info for each client that connects 
	struct ClientInfo {
		int Fd;
		char Name[NAME_LEN];
		int InUse;
		int NakNum;
	};

		// table of all clients, starts empty
	struct ClientInfo Clients[MAX_CLIENTS];

	// counts how many packets the server has sent
	int ServerPacketNum = 0;


	// Fd = client's socket, Verb = type of packet, Src = who it's from,
	// Dst = who it's for, Text = the message
	void send_packet(int Fd, int Verb, const char *Src, const char *Dst, const char *Text) {
		struct packet Pkt;
		memset(&Pkt, 0, sizeof(Pkt));	// clear the packet

		ServerPacketNum++;		// server counts its own packets
		Pkt.num_packet = ServerPacketNum;
		Pkt.version = VERSION;
		Pkt.verb = Verb;
		strncpy(Pkt.source, Src, NAME_LEN - 1);
		strncpy(Pkt.dest, Dst, NAME_LEN - 1);
		strncpy(Pkt.data, Text, DATA_LEN - 1);

		// put the checksum in too (clients only use it for a warning)
		Pkt.checksum = checksum(Pkt.data, DATA_LEN);

		send(Fd, &Pkt, sizeof(Pkt), 0);
		}


	// NEW v3: passes a chat message on to one client without changing it
	// Fd = receiver's socket, from = sender's name, pkt = the MSG packet that came in
	// The data is copied as it is (still scrambled) and the cipher field is kept,
	// so the receiver knows how to unscramble it. The server never has the secret.
	void forward_msg(int Fd, const char *from, struct packet *pkt) {
		struct packet Out;
		memset(&Out, 0, sizeof(Out));

		ServerPacketNum++;
		Out.num_packet = ServerPacketNum;
		Out.version = VERSION;
		Out.verb = VERB_DELIVER;
		strncpy(Out.source, from, NAME_LEN - 1);
		strncpy(Out.dest, pkt->dest, NAME_LEN - 1);	// "all" or the receiver's name
		memcpy(Out.data, pkt->data, DATA_LEN);		// still scrambled
		Out.cipher = pkt->cipher;			// tells the receiver how it was scrambled
		Out.checksum = checksum(Out.data, DATA_LEN);

		send(Fd, &Out, sizeof(Out), 0);
	}

	// skip = row to leave out (the sender), -1 = send to everyone. Sends the same packet to everyone who is logged in
	// verb = type of packet, src = who it's from, text = the message
	void send_to_all(int skip, int verb, const char *src, const char *text) {
		for (int i = 0; i < MAX_CLIENTS; i++) {

			// only rows that are used, logged in, and not the one to skip
			if (Clients[i].InUse && Clients[i].Name[0] != '\0' && i != skip)
				send_packet(Clients[i].Fd, verb, src, "all", text);
		}
		}

	// takes a client out of the table and tells everyone they left, row = which row in the table to remove
	void remove_client(int row) {
		char LeftMsg[DATA_LEN];

		close(Clients[row].Fd);
		Clients[row].InUse = 0;
		Clients[row].NakNum = 0;

		// only say "left" if they had logged in with a name
		if (Clients[row].Name[0] != '\0') {
			snprintf(LeftMsg, sizeof(LeftMsg), "%s has left the conversation", Clients[row].Name);
			printf("%s\n", LeftMsg);
			send_to_all(-1, VERB_LEFT, "server", LeftMsg);
		}
		// chekcs if the row is empty
		Clients[row].Name[0] = '\0';
	}

	// checks if the packet got damaged,row = sender's row, pkt = the packet it sent. Returns 1 if the checksum is good, 0 if it is bad
	int check_packet(int row, struct packet *pkt) {
		// name that is shown in the log
		char Sender[NAME_LEN + 8];
		// packet # that is send bacm in the NAK
		char NakText[DATA_LEN];

		// server works out the checksum of the data again
		unsigned short ServerSum = checksum(pkt->data, DATA_LEN);

		// use the username, or the slot number if they haven't logged in yet
		if (Clients[row].Name[0] == '\0')
			snprintf(Sender, sizeof(Sender), "slot %d", row);
		else
			snprintf(Sender, sizeof(Sender), "%s", Clients[row].Name);

		// checksums don't match = packet was damaged
		if (ServerSum != pkt->checksum) {
			// 1. show the error and the packet number on the server
			printf("*** ERROR: packet %d from %s has a bad checksum (got 0x%04X, should be 0x%04X), sending NAK\n",
			       pkt->num_packet, Sender, pkt->checksum, ServerSum);

			// 2. send a NAK so the client sends it again
			snprintf(NakText, sizeof(NakText), "%d", pkt->num_packet);
			send_packet(Clients[row].Fd, VERB_NAK, "server", Clients[row].Name, NakText);

			// remember it so we can tell when it comes back
			Clients[row].NakNum = pkt->num_packet;
			return 0;
		}

		// checksum is good, and this packet is asked again
		if (Clients[row].NakNum != 0 && pkt->num_packet == Clients[row].NakNum) {

			printf("packet %d from %s was resent and it's good now (0x%04X), recovered\n",
			       pkt->num_packet, Sender, ServerSum);
			Clients[row].NakNum = 0;
		} else {
			printf("packet %d from %s, checksum is fine (0x%04X)\n", pkt->num_packet, Sender, ServerSum);
		}
		return 1;
	}

	// does what the packet asks for (only called if the checksum was good)
	// row = sender's row in the table, pkt = the packet they sent
	void handle_packet(int row, struct packet *pkt) {
		char Reply[DATA_LEN];	// text we send back

		switch (pkt->verb) {

		case VERB_LOGIN:
			// check if someone already has this name
			for (int j = 0; j < MAX_CLIENTS; j++) {
				if (j != row && Clients[j].InUse && strcmp(Clients[j].Name, pkt->source) == 0) {
					send_packet(Clients[row].Fd, VERB_ERROR, "server", pkt->source, "Name already taken");
					printf("login refused, %s is already taken\n", pkt->source);
					remove_client(row);
					return;
				}
			}
			// name is free so save it
			strncpy(Clients[row].Name, pkt->source, NAME_LEN - 1);
			Clients[row].Name[NAME_LEN - 1] = '\0';

			// welcome the new person
			snprintf(Reply, sizeof(Reply), "Welcome %s!", Clients[row].Name);
			send_packet(Clients[row].Fd, VERB_WELCOME, "server", Clients[row].Name, Reply);

			// let everyone else know
			snprintf(Reply, sizeof(Reply), "%s has joined the conversation", Clients[row].Name);
			printf("%s\n", Reply);
			send_to_all(row, VERB_JOINED, "server", Reply);
			break;

		case VERB_MSG:
			if (strcmp(pkt->dest, "all") == 0) {
				// broadcast to everyone logged in except the sender (dest stays "all")
				for (int j = 0; j < MAX_CLIENTS; j++) {
					if (Clients[j].InUse && Clients[j].Name[0] != '\0' && j != row)
						forward_msg(Clients[j].Fd, Clients[row].Name, pkt);
				}
				send_packet(Clients[row].Fd, VERB_ACK_SRV, "server", Clients[row].Name, "sent to all");
				// snoop: server only sees the scrambled text
				printf("%s->all: %s\n", Clients[row].Name, pkt->data);
			} else {
				// private message, look for the person in the table
				int Target = -1;
				for (int j = 0; j < MAX_CLIENTS; j++) {
					if (Clients[j].InUse && strcmp(Clients[j].Name, pkt->dest) == 0)
						Target = j;
				}

				if (Target == -1) {
					// nobody with that name is online
					snprintf(Reply, sizeof(Reply), "No user named %s", pkt->dest);
					send_packet(Clients[row].Fd, VERB_ERROR, "server", Clients[row].Name, Reply);
					printf("%s tried to message %s but they are not online\n", Clients[row].Name, pkt->dest);
				} else {
					// send it to them and tell the sender it went through
					forward_msg(Clients[Target].Fd, Clients[row].Name, pkt);
					send_packet(Clients[row].Fd, VERB_ACK_SRV, "server", Clients[row].Name, "delivered");
					// snoop: server only sees the scrambled text
					printf("%s->%s: %s\n", Clients[row].Name, pkt->dest, pkt->data);
				}
			}
			break;

		case VERB_WHO:
			// make a list of names like "yash bob "
			Reply[0] = '\0';
			for (int j = 0; j < MAX_CLIENTS; j++) {
				if (Clients[j].InUse && Clients[j].Name[0] != '\0') {
					strncat(Reply, Clients[j].Name, DATA_LEN - strlen(Reply) - 1);
					strncat(Reply, " ", DATA_LEN - strlen(Reply) - 1);
				}
			}
			send_packet(Clients[row].Fd, VERB_WHOLIST, "server", Clients[row].Name, Reply);
			printf("%s used who:, online now: %s\n", Clients[row].Name, Reply);
			break;

		case VERB_BYE:
			// say bye and take them out of the table
			send_packet(Clients[row].Fd, VERB_GOODBYE, "server", Clients[row].Name, "Sorry to see you go");
			remove_client(row);
			break;

		case VERB_ACK:
			// client got the message (like the ACK from rdt in class)
			printf("got ACK from %s\n", Clients[row].Name);
			break;

		default:
			printf("unknown verb %d from slot %d, ignoring it\n", pkt->verb, row);
		}
	}

// main: sets up the server and handles all the clients
// no arguments, the port is in protocol.h
int main(void) {
	// make a TCP socket
	int ListenFd = socket(AF_INET, SOCK_STREAM, 0);
	if (ListenFd < 0) {
		perror("socket");
		exit(1);
	}

	// so I can restart the server right away
	int on = 1;
	setsockopt(ListenFd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));

	// server address: any IP on loki, my port
	struct sockaddr_in ServerAddr;
	memset(&ServerAddr, 0, sizeof(ServerAddr));
	ServerAddr.sin_family = AF_INET;
	ServerAddr.sin_addr.s_addr = INADDR_ANY;
	ServerAddr.sin_port = htons(PORT);

	// bind to my port, then listen (up to 5 waiting)
	if (bind(ListenFd, (struct sockaddr *)&ServerAddr, sizeof(ServerAddr)) < 0) {
		perror("bind");
		exit(1);
	}
	if (listen(ListenFd, 5) < 0) {
		perror("listen");
		exit(1);
	}

	printf("server (version %d) is running on port %d, waiting for clients\n", VERSION, PORT);
	fflush(stdout);

	// keeps running until Ctrl+C
	while (1) {
		// put the listening socket and all clients in the set for select()
		fd_set ReadSet;
		FD_ZERO(&ReadSet);
		FD_SET(ListenFd, &ReadSet);
		int MaxFd = ListenFd;

		for (int i = 0; i < MAX_CLIENTS; i++) {
			if (Clients[i].InUse == 0)
				continue;
			FD_SET(Clients[i].Fd, &ReadSet);
			if (Clients[i].Fd > MaxFd)
				MaxFd = Clients[i].Fd;
		}

		// wait here until something comes in
		if (select(MaxFd + 1, &ReadSet, NULL, NULL, NULL) < 0) {
			perror("select");
			continue;
		}

		// someone new is connecting
		if (FD_ISSET(ListenFd, &ReadSet)) {
			int NewFd = accept(ListenFd, NULL, NULL);

			// find a free row
			int slot = -1;
			for (int i = 0; i < MAX_CLIENTS && slot == -1; i++) {
				if (Clients[i].InUse == 0)
					slot = i;
			}

			if (slot == -1) {
				// no room left
				send_packet(NewFd, VERB_ERROR, "server", "", "Full server");
				close(NewFd);
				printf("server is full, turned a client away\n");
			} else {
				// save them, the name comes later with LOGIN
				Clients[slot].Fd = NewFd;
				Clients[slot].InUse = 1;
				Clients[slot].Name[0] = '\0';
				Clients[slot].NakNum = 0;
				printf("new client connected, put in slot %d\n", slot);
			}
		}

		// will check each client for a packet
		for (int i = 0; i < MAX_CLIENTS; i++) {
			if (Clients[i].InUse == 0 || !FD_ISSET(Clients[i].Fd, &ReadSet))
				continue;

			struct packet pkt;
			int Bytes = recv(Clients[i].Fd, &pkt, sizeof(pkt), MSG_WAITALL);

			// 0 or less means they closed the connection
			if (Bytes <= 0) {
				remove_client(i);
				continue;
			}

			// wrong version, tell them and skip it
			if (pkt.version != VERSION) {
				printf("packet %d from slot %d is version %d, not %d, ignoring it\n",
				       pkt.num_packet, i, pkt.version, VERSION);
				send_packet(Clients[i].Fd, VERB_ERROR, "server", Clients[i].Name, "Wrong protocol version");
				continue;
			}

			// check the checksum first, only use the packet if it's good
			if (check_packet(i, &pkt) == 1)
				handle_packet(i, &pkt);
		}
		fflush(stdout);
	}

	close(ListenFd);
	return 0;
}
