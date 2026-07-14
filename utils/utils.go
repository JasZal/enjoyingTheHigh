package utils

import (
	"fmt"
	"log"
	"os"
)

func UNUSED(args ...interface{}) {

}

// writes results into file
func Write(filename string, message string, append bool) {

	var file *os.File
	var err error

	if append {
		file, err = os.OpenFile(filename, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0755)
	} else {
		file, err = os.OpenFile(filename, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0755)
	}

	if err != nil {
		log.Fatal(err)
	}
	defer file.Close()

	_, err = file.WriteString(message)
	if err != nil {
		log.Fatal(err)
	}

}

// prints given string if debugging is active
func Debug(s string, deb bool) {
	if deb {
		fmt.Print(s)
	}
}
