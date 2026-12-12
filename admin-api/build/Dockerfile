FROM phusion/baseimage:noble-1.0.2

RUN apt-get update
RUN apt-get install -y openjdk-21-jdk-headless libnss3 nss-plugin-pem ca-certificates
RUN DEBIAN_FRONTEND=noninteractive apt-get install -y python3 tree curl wget unzip zip httpie
RUN DEBIAN_FRONTEND=noninteractive TZ=America/Sao_Paulo apt-get install -y tzdata
RUN apt-get clean
RUN rm -rf /tmp/* /var/tmp/*

ENV JAVA_HOME /usr/lib/jvm/java-21-openjdk-amd64
ENV TZ=America/Sao_Paulo
RUN ln -snf /usr/share/zoneinfo/$TZ /etc/localtime && echo $TZ > /etc/timezone
RUN DEBIAN_FRONTEND=noninteractive dpkg-reconfigure tzdata

ADD lib  /opt/morbid/service/lib
ADD bin  /opt/morbid/service/bin

RUN mkdir -p /etc/service/morbid-admin-api
ADD run      /etc/service/morbid-admin-api/run

CMD ["/sbin/my_init"]
