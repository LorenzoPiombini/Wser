# Wser - HTTP server

the idea is to have an http server plug and play, no configurations need it, at least for development.  

# Supported OS
running on Linux and macOS.
on Linux you need super user privileges to run the server on port 80 and/or 443 (HTTPS)
on macOS a regular user can access both ports without needing root permissions.
Windows is comming next


## HTTP version supported
---
HTTP/1.1 is the default, and only version, I don't see the necessity to implement HTTP2.

## On Linux
if you dont have root privileges the program will try  
to listen on port 8080, if you run *wser* with superuser privileges it will listen  
to incoming connections to port 80.

a message stating the port where the server is listening on, will be displaied to  the console.

based on your user permission *Wser* will create a www directory, if you are root it will be at the '/' level whereas if you are running the program   
as a regular user the www directory will be placed on your home directory. 

to serve the website you have to put your .html .css .js images and so on inside the www directory. 

upon first execution wser will place a very basic index.html file inside ./www 

## Linux packages

Wser has x86-64 packages for Debian, Ubuntu and Fedora. The [Linux package
guide](documentation/LINUX_RELEASE.md) covers installation with APT or DNF,
building the packages and signing a package repository.

## Production TLS on Linux

See [Certbot automatic renewal for Wser](documentation/CERTBOT_AUTOMATIC_RENEWAL.md) for a
systemd-based HTTPS deployment and trusted automatic-renewal setup.



