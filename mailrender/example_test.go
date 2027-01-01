// SPDX-License-Identifier: Apache-2.0

package mailrender_test

import (
	"fmt"
	"strings"

	"github.com/ostendorf-cloud/accounts-go/mailrender"
)

func ExampleRender() {
	brand := mailrender.Brand{Name: "Example Calendar", LogoURL: "https://example.com/logo-white.png", Accent: "#164E63"}
	message := mailrender.Message{
		Language: "en", Heading: "Calendar invitation",
		Paragraphs: []string{"Sign in to see the shared calendar."},
		Facts:      []mailrender.Fact{{Label: "Calendar", Value: "Team events"}},
		Action:     mailrender.Link{Label: "Open calendar", URL: "https://example.com/share#dummy"},
		Fallback:   "Open in browser",
		Notes:      []string{"This invitation expires on January 3, 2030."},
	}
	htmlBody, textBody, err := mailrender.Render(brand, message)
	if err != nil {
		panic(err)
	}
	title, _, _ := strings.Cut(htmlBody, "</title>")
	_, title, _ = strings.Cut(title, "<title>")
	fmt.Println("<title>" + title + "</title>")
	fmt.Print(textBody)
	// Output:
	// <title>Calendar invitation</title>
	// Example Calendar
	//
	// Calendar invitation
	//
	// Sign in to see the shared calendar.
	//
	// Calendar: Team events
	//
	// Open calendar
	// Open in browser
	// https://example.com/share#dummy
	//
	// This invitation expires on January 3, 2030.
}
