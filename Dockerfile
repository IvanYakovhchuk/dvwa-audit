FROM docker.io/library/php:8.4-apache

LABEL org.opencontainers.image.source="https://github.com/digininja/DVWA"
LABEL org.opencontainers.image.description="Isolated DVWA target for RGR Variant 23 (PHP, OS Command Injection)"

WORKDIR /var/www/html

RUN apt-get update \
 && export DEBIAN_FRONTEND=noninteractive \
 && apt-get install -y --no-install-recommends \
      zlib1g-dev \
      libpng-dev \
      libjpeg-dev \
      libfreetype6-dev \
      iputils-ping \
      unzip \
 && apt-get clean -y \
 && rm -rf /var/lib/apt/lists/* \
 && docker-php-ext-configure gd --with-jpeg --with-freetype \
 && a2enmod rewrite \
 && docker-php-ext-install gd mysqli pdo pdo_mysql

COPY --from=composer:2 /usr/bin/composer /usr/local/bin/composer

COPY --chown=www-data:www-data dvwa/ /var/www/html/
COPY --chown=www-data:www-data dvwa/config/config.inc.php.dist /var/www/html/config/config.inc.php

RUN cd /var/www/html/vulnerabilities/api \
 && composer install --no-interaction --no-progress \
 && chown -R www-data:www-data /var/www/html

EXPOSE 80
