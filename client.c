//File: client.c
//Name: Yash Patel
//ID: 0760718
//Date: Nov 30, 2026
//Version 3: scrambles chat messages with ROT before sending and unscrambles
//           them when they arrive. The shift is read from secret.txt.
//Usage: ./client [username]    (no name = your loki login, -h = show usage)
//Sources:
// - COIS 3380 Network Sockets notes: socket(), connect(), select() (slides 15, 36-45, 67-74)
// - Beej's Guide to Network Programming (https://beej.us/guide/bgnet/)
// - COIS 4310 Chapter 3 slides: Internet checksum, RDT 2.0 (ACK/NAK)
// - rand()/srand() from the C library (man 3 rand)

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <arpa/inet.h>
#include <sys/select.h>
#include "protocol.h"

int packet_count = 0;  // Number of packets this client has sent
struct packet sent_packets[SAVED];	// copies of last 32 packets.
int Shift = 0;			// NEW v3: shared secret, read from secret.txt

// shows how to run the client. name = how the program was started (argv[0])
void print_help(const char *name) {
        printf("How to run: %s [username]\n", name);
        printf("If no username is given, your loki login is used.\n");
        printf("Username can be up to %d characters. Example: %s yash\n", NAME_LEN - 1, name);
}

// NEW v3: reads the shared secret (how many places to shift) from secret.txt
// no parameters, sets the global Shift. Quits if the file is missing or the number is bad
void read_secret(void) {
        FILE *f = fopen(SECRET_FILE, "r");
        if (f == NULL) {
                printf("Can't open %s, it needs the shared secret (a number from 1 to 25)\n", SECRET_FILE);
                exit(1);
        }
        if (fscanf(f, "%d", &Shift) != 1 || Shift < 1 || Shift > 25) {
                printf("%s must have a number from 1 to 25 in it\n", SECRET_FILE);
                fclose(f);
                exit(1);
        }
        fclose(f);
}

// NEW v3: ROT cipher. text = message to change, way = 1 to scramble, -1 to unscramble
// letters move Shift places (wraps around after z), digits move Shift % 10 places,
// everything else (spaces, !, ?) stays the same
void rot(char *text, int way) {
        for (int i = 0; text[i] != '\0'; i++) {
                char c = text[i];
                if (c >= 'a' && c <= 'z')
                        text[i] = 'a' + (c - 'a' + way * Shift + 26) % 26;
                else if (c >= 'A' && c <= 'Z')
                        text[i] = 'A' + (c - 'A' + way * Shift + 26) % 26;
                else if (c >= '0' && c <= '9')
                        text[i] = '0' + (c - '0' + way * (Shift % 10) + 10) % 10;
        }
}

// pkt = packet about to be sent
// picks a random number 0 to 1; if it is above 0.9 (about 10%), the checksum is set to 0
// so the server finds an error, like a packet damaged on the way
void corrupt(struct packet *pkt) {
        double r = (double)rand() / RAND_MAX;
        if (r > ERROR_RATE) {
                unsigned short real = pkt->checksum;
                pkt->checksum = 0;                      // wrong checksum
                if (real == 0)                          // if the real one was 0, use 1 instead
                        pkt->checksum = 1;
                printf("  [test] messing up checksum of packet %d (random was %.4f)\n", pkt->num_packet, r);
        }
}

// makes a packet and sends it to the server
// fd = socket, verb = type of packet, src = my name, dst = who it's for, text = the message
void send_packet(int fd, int verb, const char *src, const char *dst, const char *text) {
        struct packet pkt;
        memset(&pkt, 0, sizeof(pkt));   // clear the packet

        packet_count++;
        pkt.num_packet = packet_count;
        pkt.version = VERSION;
        pkt.verb = verb;
        strncpy(pkt.source, src, NAME_LEN - 1);
        strncpy(pkt.dest, dst, NAME_LEN - 1);
        strncpy(pkt.data, text, DATA_LEN - 1);

        // NEW v3: scramble chat messages before they leave, and say how in the header
        if (verb == VERB_MSG) {
                rot(pkt.data, 1);
                pkt.cipher = CIPHER_ROT;
        }

        // get the checksum for the message (the scrambled one, since that is what gets sent)
        pkt.checksum = checksum(pkt.data, DATA_LEN);

        // save a copy if the server wants it
        sent_packets[pkt.num_packet % SAVED] = pkt;

        // sometimes break the checksum because of the testing
        corrupt(&pkt);

        printf("  sent packet %d (checksum 0x%04X)\n", pkt.num_packet, pkt.checksum);
        send(fd, &pkt, sizeof(pkt), 0);
}

// prints what the server sent
// pkt = packet from the server, me = my username
void show_packet(struct packet *pkt, const char *me) {
        switch (pkt->verb) {
        case VERB_WELCOME:
                printf("[server] %s\n", pkt->data);
                break;
        case VERB_DELIVER:
                // dest is "all" for a broadcast, or my name for a private message
                if (strcmp(pkt->dest, "all") == 0)
                        printf("[to all] %s: %s\n", pkt->source, pkt->data);
                else if (strcmp(pkt->source, me) == 0)
                        printf("[private, from yourself] %s: %s\n", pkt->source, pkt->data);
                else
                        printf("[private] %s: %s\n", pkt->source, pkt->data);
                break;
        case VERB_JOINED:
        case VERB_LEFT:
                printf("*** %s ***\n", pkt->data);
                break;
        case VERB_WHOLIST:
                printf("Online: %s\n", pkt->data);
                break;
        case VERB_ACK_SRV:
                printf("(message %s)\n", pkt->data);
                break;
        case VERB_GOODBYE:
                printf("[server] %s\n", pkt->data);
                break;
        case VERB_ERROR:
                printf("[error] %s\n", pkt->data);
                break;
        case VERB_NAK:
                // RDT 2.0 from class: checksum didn't match, so server wants a retransmit
                printf("[NAK] packet %s had a bad checksum, retransmitting\n", pkt->data);
                break;
        default:
                printf("Unknown packet (verb %d)\n", pkt->verb);
       }
}

// main: connects to the server and runs the chat
// argc = how many words were typed, argv[1] = username (optional)
int main(int argc, char *argv []) {

        // if there are too many names or -h, show how to run it
        if (argc > 2 || (argc == 2 && (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0))) {
                print_help(argv[0]);
                return argc > 2;
        }

        // use the name typed, otherwise use the loki login name
        const char *LoginName = (argc == 2) ? argv[1] : getenv("USER");
        if (LoginName == NULL || LoginName[0] == '\0')
                LoginName = "guest";

        // name can't be more than 20 characters
        if (strlen(LoginName) > NAME_LEN - 1) {
                printf("Username is too long (max %d characters)\n", NAME_LEN - 1);
                print_help(argv[0]);
                return 1;
        }
        char UserName[NAME_LEN];
        strncpy(UserName, LoginName, NAME_LEN - 1);
        UserName[NAME_LEN - 1] = '\0';

        // start the random numbers (time + process id so every run is different)
        srand(time(NULL) ^ getpid());

        // get the shared secret before connecting
        read_secret();

        // make a TCP socket like the server
        int SockFd = socket(AF_INET, SOCK_STREAM, 0);
        if (SockFd <= -1) {perror("socket"); exit(1);}

        // server address, the server runs on loki too so it is 127.0.0.1
        struct sockaddr_in ServerAddr;
        memset(&ServerAddr, 0, sizeof(ServerAddr));
        ServerAddr.sin_family = AF_INET;
        ServerAddr.sin_port = htons(PORT);
        inet_pton(AF_INET, "127.0.0.1", &ServerAddr.sin_addr);

        // connect to the server and also prints 
        if (connect(SockFd, (struct sockaddr *)&ServerAddr, sizeof(ServerAddr)) < 0) {
                perror("connect"); exit(1);}

        printf("Connected as %s (SCP version %d). Type name:message, all:message, who: or bye\n",
               UserName, VERSION);

        // first packet is until log in
        send_packet(SockFd, VERB_LOGIN, UserName, "server", "");

        // loop until bye
        while (1) {
                fflush(stdout);

                // watches the keyboard and server socket at the same time
                fd_set ReadSet;
                FD_ZERO(&ReadSet);
                FD_SET(0, &ReadSet);
                FD_SET(SockFd, &ReadSet);

                // wait until one of them has something
                if (select(SockFd + 1, &ReadSet, NULL, NULL, NULL) < 0) {
                        perror("select"); break;
                }

                // cleint typed something in the server
                if (FD_ISSET(0, &ReadSet)) {
                        char Line[DATA_LEN + NAME_LEN + 2];
                        if (fgets(Line, sizeof(Line), stdin) == NULL)
                                break;
                        Line[strcspn(Line, "\n")] = '\0';      // take off the enter key

                        if (strcmp(Line, "bye") == 0)
                                send_packet(SockFd, VERB_BYE, UserName, "server", "");
                        else if (strcmp(Line, "who:") == 0)
                                send_packet(SockFd, VERB_WHO, UserName, "server", "");
                        else {
                                // split "name:message" at the first 
                                char *Colon = strchr(Line, ':');
                                if (Colon == NULL) {
                                        printf("Format is name:message or all:message\n");
                                } else {
                                        *Colon = '\0';
                                        char *Dest = Line;             
                                        char *Message = Colon + 1;     

                                        // checks name and message size before sending
                                        if (strlen(Dest) == 0 || strlen(Dest) > NAME_LEN - 1)
                                                printf("Name before ':' must be 1-%d characters\n", NAME_LEN - 1);
                                        else if (strlen(Message) > DATA_LEN - 1)
                                                printf("Message is too long (max 256)\n");
                                        else
                                                send_packet(SockFd, VERB_MSG, UserName, Dest, Message);
                                }
                        }
                }

                // server sent if condication followed prints server closed connection
                if (FD_ISSET(SockFd, &ReadSet)) {
                        struct packet Pkt;
                        if (recv(SockFd, &Pkt, sizeof(Pkt), MSG_WAITALL) <= 0) {
                                printf("Server closed connection\n");
                                break;
                        }

                        // checks server checksum but it prints a warning
                        if (checksum(Pkt.data, DATA_LEN) != Pkt.checksum)
                                printf("[warning] packet %d from server has a bad checksum\n", Pkt.num_packet);

                        // Unscramble message before showing it
                        if (Pkt.verb == VERB_DELIVER && Pkt.cipher == CIPHER_ROT)
                                rot(Pkt.data, -1);

                        show_packet(&Pkt, UserName);

                        // Sends packet again from the saved copies
                        if (Pkt.verb == VERB_NAK) {
                                int PacketNum = atoi(Pkt.data);                // packet number the server wants
                                struct packet *Copy = &sent_packets[PacketNum % SAVED];

                                if (PacketNum <= 0 || Copy->num_packet != PacketNum)
                                        printf("[error] can't resend packet %d, no copy kept\n", PacketNum);
                                else {
                                        // same packet, correct checksum 
                                        Copy->checksum = checksum(Copy->data, DATA_LEN);
                                        printf("  [packet %d re-sent, checksum 0x%04X]\n", PacketNum, Copy->checksum);
                                        send(SockFd, Copy, sizeof(*Copy), 0);
                                }
                        }

                        // sends ACK  to server knows the message has been recived
                        if (Pkt.verb == VERB_DELIVER)
                                send_packet(SockFd, VERB_ACK, UserName, Pkt.source, "");

                        // leaves the loop and says goodbye
                        if (Pkt.verb == VERB_GOODBYE)
                                break;
                }
        }

        close(SockFd);
        return 0;
       }
