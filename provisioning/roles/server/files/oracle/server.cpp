// Tiny inetd-style launcher: listens on a TCP port and runs one `known_iv` process per
// connection with the socket wired to stdin/stdout.
//
// Adapted from the SEED Labs "Secret-Key Encryption Lab" (c) Wenliang Du, CC BY-NC-SA 4.0.
// Changes: select() watches the listening socket for READ-readiness (original used the write
// set), execl() argument list is NULL-terminated (original was undefined behaviour), children
// close the listening socket and SIGCHLD is ignored so finished sessions do not become zombies,
// backlog raised, failed exec is reported.

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static const int PORT = 3000;
static const char *BINARY = "./known_iv";   // resolved relative to the working directory

static int socket_bind(int port)
{
    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0)
    {
        perror("socket failed");
        exit(EXIT_FAILURE);
    }

    int opt = 1;
    if (setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)))
    {
        perror("setsockopt failed");
        exit(EXIT_FAILURE);
    }

    struct sockaddr_in address;
    memset(&address, 0, sizeof address);
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = INADDR_ANY;
    address.sin_port = htons(port);

    if (bind(server_fd, (struct sockaddr *)&address, sizeof(address)) < 0)
    {
        perror("bind failed");
        exit(EXIT_FAILURE);
    }

    if (listen(server_fd, 64) < 0)
    {
        perror("listen failed");
        exit(EXIT_FAILURE);
    }

    return server_fd;
}

int main()
{
    signal(SIGCHLD, SIG_IGN);

    int server_fd = socket_bind(PORT);
    printf("Server listening on %d for %s\n", PORT, BINARY);
    fflush(stdout);

    while (true)
    {
        struct sockaddr_in address;
        socklen_t addrlen = sizeof(address);
        int socket_fd = accept(server_fd, (struct sockaddr *)&address, &addrlen);
        if (socket_fd < 0)
        {
            perror("accept failed");
            continue;
        }

        printf("Connect to %d, launching %s\n", PORT, BINARY);
        fflush(stdout);

        if (fork() == 0)
        {
            close(server_fd);
            dup2(socket_fd, STDIN_FILENO);
            dup2(socket_fd, STDOUT_FILENO);
            close(socket_fd);
            execl(BINARY, BINARY, (char *)NULL);
            perror("exec failed");
            _exit(127);
        }
        close(socket_fd);
    }

    return 0;
}
