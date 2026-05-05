idf_component_register(SRCS "src/rampart_crypto.c" "src/rampart_buffer.c"
                       INCLUDE_DIRS "include"
                       REQUIRES mbedtls nvs_flash esp_system)
